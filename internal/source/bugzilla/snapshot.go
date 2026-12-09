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
	"unicode"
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
func (bug *Bug) UnmarshalJSON(data []byte) error {
	// A plain copy of the type avoids recursively invoking this decoder.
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
	*bug = Bug(decoded.bugFields)
	return json.Unmarshal(decoded.DuplicateOf, &bug.DuplicateOf)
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
func (snapshot Snapshot) Validate() error {
	if snapshot.SchemaVersion != 2 {
		return fmt.Errorf("bugzilla: snapshot schema must be 2; rerun sync-bugzilla with --sbom and --max-age=0")
	}
	if _, err := ParseBaseURL(snapshot.BaseURL); err != nil {
		return err
	}
	switch {
	case snapshot.Fetched.IsZero():
		return fmt.Errorf("bugzilla: missing fetch time")
	case len(snapshot.Packages) == 0:
		return fmt.Errorf("bugzilla: missing package scope")
	case snapshot.Bugs == nil:
		return fmt.Errorf("bugzilla: missing reports")
	}
	for _, name := range snapshot.Packages {
		if !packageName.MatchString(name) {
			return fmt.Errorf("bugzilla: invalid package scope %q", name)
		}
	}
	return validateBugs(snapshot.Bugs)
}

// ParseBaseURL validates a source URL and normalizes DNS casing and trailing slashes.
func ParseBaseURL(raw string) (*url.URL, error) {
	address, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil {
		return nil, fmt.Errorf("bugzilla: invalid base URL %q", raw)
	}
	isHTTP := address.Scheme == "https" || address.Scheme == "http"
	hasRequestDetails := address.User != nil || strings.ContainsAny(raw, "?#")
	if address.Hostname() == "" || !isHTTP || hasRequestDetails {
		return nil, fmt.Errorf("bugzilla: invalid base URL %q", raw)
	}
	address.Scheme = strings.ToLower(address.Scheme)
	// IPv6 zones are case-sensitive. Unicode hosts must reach acquisition's ASCII check unchanged.
	if strings.Contains(address.Hostname(), ":") {
		return address, nil
	}
	for _, character := range address.Hostname() {
		if character > unicode.MaxASCII {
			return address, nil
		}
	}
	address.Host = strings.ToLower(address.Host)
	return address, nil
}

func validateBugs(bugs []Bug) error {
	seenBugIDs := map[int]bool{}
	for _, bug := range bugs {
		switch {
		case bug.ID <= 0:
			return fmt.Errorf("bugzilla: invalid report ID %d", bug.ID)
		case seenBugIDs[bug.ID]:
			return fmt.Errorf("bugzilla: duplicate report %d", bug.ID)
		case strings.TrimSpace(bug.Summary) == "":
			return fmt.Errorf("bugzilla: report %d is missing summary", bug.ID)
		case bug.Alias == nil:
			return fmt.Errorf("bugzilla: report %d is missing aliases", bug.ID)
		case bug.Modified.IsZero():
			return fmt.Errorf("bugzilla: report %d is missing modification time", bug.ID)
		case bug.Product != Product || bug.Component != Component:
			return fmt.Errorf("bugzilla: report %d has unexpected product %q or component %q", bug.ID, bug.Product, bug.Component)
		}
		seenBugIDs[bug.ID] = true
	}
	return nil
}

// MissingPackages returns inventory names not yet included in the search.
func (snapshot Snapshot) MissingPackages(packageNames []string) []string {
	coveredNames := map[string]bool{}
	for _, name := range snapshot.Packages {
		coveredNames[name] = true
	}
	var missing []string
	for _, name := range packageNames {
		if !coveredNames[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

// Extend combines a new-package search with a fresh cache from the same source.
// Retaining the older timestamp prevents refreshing the age of reused records.
func (snapshot *Snapshot) Extend(previous Snapshot) {
	snapshot.Packages = append(snapshot.Packages, previous.Packages...)
	slices.Sort(snapshot.Packages)
	snapshot.Packages = slices.Compact(snapshot.Packages)

	snapshot.Bugs = mergeReports(snapshot.Bugs, previous.Bugs)

	// A new package search must not renew the lifetime of the reused records.
	snapshot.Fetched = previous.Fetched
}

func mergeReports(groups ...[]Bug) []Bug {
	bugsByID := map[int]Bug{}
	for _, bugs := range groups {
		for _, bug := range bugs {
			previous, found := bugsByID[bug.ID]
			if !found || bug.Modified.After(previous.Modified) {
				bugsByID[bug.ID] = bug
			}
		}
	}
	bugs := make([]Bug, 0, len(bugsByID))
	for _, bug := range bugsByID {
		bugs = append(bugs, bug)
	}
	slices.SortFunc(bugs, func(first, second Bug) int { return first.ID - second.ID })
	return bugs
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
func (snapshot Snapshot) Save(path string) error {
	if err := snapshot.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating Bugzilla snapshot directory: %w", err)
	}
	// Keep the temporary file beside the cache so the final rename stays on
	// one filesystem and failed refreshes leave the previous snapshot intact.
	temporaryFile, err := os.CreateTemp(filepath.Dir(path), ".bugzilla-*.json")
	if err != nil {
		return fmt.Errorf("creating Bugzilla snapshot: %w", err)
	}
	defer func() { _ = os.Remove(temporaryFile.Name()) }()
	defer func() { _ = temporaryFile.Close() }()
	if err := json.NewEncoder(temporaryFile).Encode(snapshot); err != nil {
		return fmt.Errorf("encoding Bugzilla snapshot: %w", err)
	}
	writtenFile, err := temporaryFile.Stat()
	if err != nil {
		return fmt.Errorf("checking Bugzilla snapshot size: %w", err)
	}
	if writtenFile.Size() > maxSnapshotBytes {
		return fmt.Errorf("bugzilla: snapshot exceeds %d bytes", maxSnapshotBytes)
	}
	mode := os.FileMode(0o644)
	if destination, err := os.Stat(path); err == nil {
		mode = destination.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking Bugzilla snapshot permissions: %w", err)
	}
	if err := temporaryFile.Chmod(mode); err != nil {
		return fmt.Errorf("setting Bugzilla snapshot permissions: %w", err)
	}
	if err := temporaryFile.Close(); err != nil {
		return fmt.Errorf("closing Bugzilla snapshot: %w", err)
	}
	if err := os.Rename(temporaryFile.Name(), path); err != nil {
		return fmt.Errorf("replacing Bugzilla snapshot: %w", err)
	}
	return nil
}
