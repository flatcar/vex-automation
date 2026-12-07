// Package bugzilla reads public Gentoo security-report metadata and associates
// it with shipped ebuilds without inferring affected version ranges.
package bugzilla

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is Gentoo's public Bugzilla installation.
	DefaultBaseURL = "https://bugs.gentoo.org"
	// Product delimits the public vulnerability reports.
	Product = "Gentoo Security"
	// Component selects security vulnerability reports within Product.
	Component        = "Vulnerabilities"
	maxSnapshotBytes = 16 << 20
)

// Bug retains the evidence used to identify a report and its package.
type Bug struct {
	ID          int       `json:"id"`
	Alias       []string  `json:"alias"`
	Summary     string    `json:"summary"`
	Product     string    `json:"product"`
	Component   string    `json:"component"`
	Modified    time.Time `json:"last_change_time"`
	DuplicateOf *int      `json:"dupe_of"`
}

// UnmarshalJSON distinguishes an absent duplicate link from an explicit null.
func (b *Bug) UnmarshalJSON(data []byte) error {
	type bugFields Bug
	var decoded struct {
		bugFields
		DuplicateOf json.RawMessage `json:"dupe_of"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if len(decoded.DuplicateOf) == 0 {
		return fmt.Errorf("bugzilla: report %d is missing dupe_of", decoded.ID)
	}
	*b = Bug(decoded.bugFields)
	return json.Unmarshal(decoded.DuplicateOf, &b.DuplicateOf)
}

// Snapshot records successful title searches for an explicit package inventory.
// It is not a mirror of Bugzilla or a completeness claim about its comments.
type Snapshot struct {
	SchemaVersion int       `json:"schema_version"`
	BaseURL       string    `json:"base_url"`
	Packages      []string  `json:"packages"`
	Fetched       time.Time `json:"fetched_at"`
	Bugs          []Bug     `json:"bugs"`
}

// Validate rejects legacy, unscoped or unusable inputs.
func (s Snapshot) Validate() error {
	if s.SchemaVersion != 2 {
		return fmt.Errorf("bugzilla: snapshot schema must be 2; rerun sync-bugzilla with --sbom")
	}
	if err := validateBaseURL(s.BaseURL); err != nil {
		return err
	}
	if s.Fetched.IsZero() || len(s.Packages) == 0 || s.Bugs == nil {
		return fmt.Errorf("bugzilla: missing fetch time, package scope or reports")
	}
	for _, name := range s.Packages {
		if !packageName.MatchString(name) {
			return fmt.Errorf("bugzilla: invalid package scope %q", name)
		}
	}
	return validateBugs(s.Bugs)
}

func validateBaseURL(raw string) error {
	address, err := url.Parse(raw)
	if err != nil || address.Host == "" || (address.Scheme != "https" && address.Scheme != "http") ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return fmt.Errorf("bugzilla: invalid base URL %q", raw)
	}
	return nil
}

func validateBugs(bugs []Bug) error {
	seen := map[int]bool{}
	for _, bug := range bugs {
		if bug.ID <= 0 || seen[bug.ID] || strings.TrimSpace(bug.Summary) == "" || bug.Alias == nil ||
			bug.Modified.IsZero() || bug.Product != Product || bug.Component != Component {
			return fmt.Errorf("bugzilla: invalid, duplicate or incorrectly scoped report %d", bug.ID)
		}
		seen[bug.ID] = true
	}
	return nil
}

// MissingPackages returns inventory names not yet included in the search.
func (s Snapshot) MissingPackages(names []string) []string {
	covered := map[string]bool{}
	for _, name := range s.Packages {
		covered[name] = true
	}
	var missing []string
	for _, name := range names {
		if !covered[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

// Extend combines a new-package search with a fresh cache from the same source.
// Retaining the older timestamp prevents refreshing the age of reused records.
func (s *Snapshot) Extend(previous Snapshot) {
	s.Packages = append(s.Packages, previous.Packages...)
	slices.Sort(s.Packages)
	s.Packages = slices.Compact(s.Packages)
	seen := map[int]bool{}
	for _, bug := range s.Bugs {
		seen[bug.ID] = true
	}
	for _, bug := range previous.Bugs {
		if !seen[bug.ID] {
			s.Bugs = append(s.Bugs, bug)
		}
	}
	slices.SortFunc(s.Bugs, func(first, second Bug) int { return first.ID - second.ID })
	s.Fetched = previous.Fetched
}

// Load validates a snapshot and identifies its exact bytes by SHA-256.
func Load(path string) (Snapshot, string, error) {
	file, err := os.Open(path) //nolint:gosec // Local input selected by the user.
	if err != nil {
		return Snapshot{}, "", fmt.Errorf("opening Bugzilla snapshot: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxSnapshotBytes+1))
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

// Save replaces the destination only after a validated snapshot is written.
func (s Snapshot) Save(path string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating Bugzilla snapshot directory: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".bugzilla-*.json")
	if err != nil {
		return fmt.Errorf("creating Bugzilla snapshot: %w", err)
	}
	defer func() { _ = os.Remove(file.Name()) }()
	defer func() { _ = file.Close() }()
	if err := json.NewEncoder(file).Encode(s); err != nil {
		return fmt.Errorf("encoding Bugzilla snapshot: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("checking Bugzilla snapshot size: %w", err)
	}
	if info.Size() > maxSnapshotBytes {
		return fmt.Errorf("bugzilla: snapshot exceeds %d bytes", maxSnapshotBytes)
	}
	if old, err := os.Stat(path); err == nil {
		if err := file.Chmod(old.Mode().Perm()); err != nil {
			return fmt.Errorf("preserving Bugzilla snapshot permissions: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking Bugzilla snapshot permissions: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("closing Bugzilla snapshot: %w", err)
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("replacing Bugzilla snapshot: %w", err)
	}
	return nil
}
