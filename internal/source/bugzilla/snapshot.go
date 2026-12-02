// Package bugzilla fetches public Gentoo security reports and associates
// them with shipped ebuilds without inferring affected version ranges.
package bugzilla

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is Gentoo's public Bugzilla installation.
	DefaultBaseURL = "https://bugs.gentoo.org"
	// Product delimits Gentoo's security-report corpus.
	Product = "Gentoo Security"
	// Component excludes non-vulnerability security-team work.
	Component        = "Vulnerabilities"
	maxSnapshotBytes = 512 << 20
)

// Bug retains the selected upstream fields and all public comments.
type Bug struct {
	ID          int       `json:"id"`
	Alias       []string  `json:"alias"`
	Summary     string    `json:"summary"`
	Product     string    `json:"product"`
	Component   string    `json:"component"`
	Status      string    `json:"status"`
	Resolution  string    `json:"resolution"`
	Created     time.Time `json:"creation_time"`
	Modified    time.Time `json:"last_change_time"`
	URL         string    `json:"url"`
	SeeAlso     []string  `json:"see_also"`
	DuplicateOf *int      `json:"dupe_of"`
	Comments    []Comment `json:"comments"`
}

// Comment zero is the report's description.
type Comment struct {
	ID      int       `json:"id"`
	Count   int       `json:"count"`
	Created time.Time `json:"creation_time"`
	Text    string    `json:"text"`
	Private bool      `json:"is_private"`
}

// UnmarshalJSON requires report identity and state at REST and snapshot boundaries.
func (b *Bug) UnmarshalJSON(data []byte) error {
	type fields Bug
	var decoded struct {
		fields
		Resolution  json.RawMessage `json:"resolution"`
		SeeAlso     json.RawMessage `json:"see_also"`
		URL         json.RawMessage `json:"url"`
		DuplicateOf json.RawMessage `json:"dupe_of"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if decoded.Alias == nil {
		return fmt.Errorf("bugzilla: missing aliases for bug %d", decoded.ID)
	}
	if strings.TrimSpace(decoded.Status) == "" || len(decoded.Resolution) == 0 || len(decoded.SeeAlso) == 0 ||
		len(decoded.URL) == 0 || len(decoded.DuplicateOf) == 0 {
		return fmt.Errorf("bugzilla: missing status, resolution, links or duplicate target for bug %d", decoded.ID)
	}
	if err := json.Unmarshal(decoded.Resolution, &decoded.fields.Resolution); err != nil {
		return err
	}
	if err := json.Unmarshal(decoded.SeeAlso, &decoded.fields.SeeAlso); err != nil {
		return err
	}
	if err := json.Unmarshal(decoded.URL, &decoded.fields.URL); err != nil {
		return err
	}
	if err := json.Unmarshal(decoded.DuplicateOf, &decoded.fields.DuplicateOf); err != nil {
		return err
	}
	*b = Bug(decoded.fields)
	return nil
}

// UnmarshalJSON distinguishes omitted evidence from explicit empty/zero values.
func (c *Comment) UnmarshalJSON(data []byte) error {
	type fields Comment
	var decoded struct {
		fields
		Text    *string `json:"text"`
		Count   *int    `json:"count"`
		Private *bool   `json:"is_private"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if decoded.Text == nil || decoded.Count == nil || decoded.Private == nil {
		return fmt.Errorf("bugzilla: missing text, count or privacy for comment %d", decoded.ID)
	}
	*c = Comment(decoded.fields)
	c.Text, c.Count, c.Private = *decoded.Text, *decoded.Count, *decoded.Private
	return nil
}

// Snapshot is the complete, replayable input shared by both sides of a diff.
type Snapshot struct {
	SchemaVersion int       `json:"schema_version"`
	BaseURL       string    `json:"base_url"`
	Product       string    `json:"product"`
	Component     string    `json:"component"`
	Started       time.Time `json:"fetch_started_at"`
	Completed     time.Time `json:"fetch_completed_at"`
	Complete      bool      `json:"complete"`
	Bugs          []Bug     `json:"bugs"`
}

func validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("bugzilla: invalid base URL %q", raw)
	}
	return nil
}

// Validate rejects snapshots that could silently omit reports or evidence.
func (s Snapshot) Validate() error {
	if s.SchemaVersion != 1 || !s.Complete || s.Bugs == nil || s.Product != Product || s.Component != Component {
		return fmt.Errorf("bugzilla: unsupported, incomplete or incorrectly scoped snapshot")
	}
	if err := validateBaseURL(s.BaseURL); err != nil {
		return err
	}
	if s.Started.IsZero() || s.Completed.IsZero() || s.Completed.Before(s.Started) {
		return fmt.Errorf("bugzilla: invalid snapshot fetch timestamps")
	}
	seen := map[int]bool{}
	for _, bug := range s.Bugs {
		if seen[bug.ID] {
			return fmt.Errorf("bugzilla: duplicate bug %d in snapshot", bug.ID)
		}
		seen[bug.ID] = true
		if err := validateBug(bug); err != nil {
			return err
		}
	}
	return nil
}

func validateBug(bug Bug) error {
	if bug.ID <= 0 || strings.TrimSpace(bug.Summary) == "" || strings.TrimSpace(bug.Status) == "" || bug.Product != Product || bug.Component != Component ||
		bug.Created.IsZero() || bug.Modified.Before(bug.Created) {
		return fmt.Errorf("bugzilla: invalid or incorrectly scoped bug %d", bug.ID)
	}
	if bug.Alias == nil || bug.Comments == nil {
		return fmt.Errorf("bugzilla: missing aliases or comments for bug %d", bug.ID)
	}
	seen := map[int]bool{}
	for _, comment := range bug.Comments {
		if comment.ID <= 0 || comment.Count < 0 || comment.Private || comment.Created.IsZero() || seen[comment.ID] {
			return fmt.Errorf("bugzilla: invalid, private or duplicate comment on bug %d", bug.ID)
		}
		seen[comment.ID] = true
	}
	return nil
}

// Load validates a local snapshot and identifies its exact bytes by SHA-256.
func Load(path string) (Snapshot, string, error) {
	f, err := os.Open(path) //nolint:gosec // Local input selected by the user.
	if err != nil {
		return Snapshot{}, "", fmt.Errorf("opening Bugzilla snapshot: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	if err != nil {
		return Snapshot{}, "", fmt.Errorf("reading Bugzilla snapshot: %w", err)
	}
	if len(data) > maxSnapshotBytes {
		return Snapshot{}, "", fmt.Errorf("bugzilla: snapshot exceeds %d bytes", maxSnapshotBytes)
	}
	var snapshot Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return Snapshot{}, "", fmt.Errorf("parsing Bugzilla snapshot: %w", err)
	}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, "", err
	}
	return snapshot, fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// Save replaces the destination only after a complete snapshot has been written.
func (s Snapshot) Save(path string) error {
	return s.save(path, maxSnapshotBytes)
}

func (s Snapshot) save(path string, maxBytes int64) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating Bugzilla snapshot directory: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".bugzilla-*.json")
	if err != nil {
		return fmt.Errorf("creating Bugzilla snapshot: %w", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()
	if err := json.NewEncoder(f).Encode(s); err != nil {
		return fmt.Errorf("encoding Bugzilla snapshot: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("checking Bugzilla snapshot size: %w", err)
	}
	if info.Size() > maxBytes {
		return fmt.Errorf("bugzilla: snapshot exceeds %d bytes", maxBytes)
	}
	if old, err := os.Stat(path); err == nil {
		if err := f.Chmod(old.Mode().Perm()); err != nil {
			return fmt.Errorf("preserving Bugzilla snapshot permissions: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking Bugzilla snapshot permissions: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing Bugzilla snapshot: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing Bugzilla snapshot: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("replacing Bugzilla snapshot: %w", err)
	}
	return nil
}
