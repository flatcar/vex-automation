package cli

import (
	"bytes"
	"encoding/json"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flatcar/vex-automation/internal/diff"
	"github.com/flatcar/vex-automation/internal/source/bugzilla"
	"github.com/openvex/go-vex/pkg/vex"
)

func writeBugzillaSnapshot(t *testing.T, path string) {
	t.Helper()
	now := time.Now().UTC()
	snapshot := bugzilla.Snapshot{SchemaVersion: 1, Complete: true, BaseURL: bugzilla.DefaultBaseURL,
		Product: bugzilla.Product, Component: bugzilla.Component, Started: now, Completed: now,
		Bugs: []bugzilla.Bug{{ID: 123, Status: "CONFIRMED", Product: bugzilla.Product, Component: bugzilla.Component,
			Summary: "sys-fs/fuse: security report", Alias: []string{"CVE-2026-33150", "CVE-2026-99999"},
			Created: now, Modified: now, Comments: []bugzilla.Comment{}},
			{ID: 124, Status: "CONFIRMED", Product: bugzilla.Product, Component: bugzilla.Component,
				Summary: "ambiguous package", Alias: []string{}, Created: now, Modified: now, Comments: []bugzilla.Comment{}},
		}}
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
}

func TestBugzillaGenerateAndDiff(t *testing.T) {
	fixture := writeDiffFixture(t)
	snapshotPath := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, snapshotPath)
	cmd := NewRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"generate", "--sbom", fixture.newSBOM, "--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", snapshotPath})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var document vex.VEX
	if err := json.Unmarshal(out.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Statements) != 2 {
		t.Fatalf("expected GLSA fixed and Bugzilla uncertain statements, got %+v", document.Statements)
	}
	if document.Statements[0].Status != vex.StatusFixed || document.Statements[1].Status != vex.StatusUnderInvestigation {
		t.Fatalf("incorrect source resolution: %+v", document.Statements)
	}
	for _, statement := range document.Statements {
		if !strings.Contains(statement.StatusNotes, "https://bugs.gentoo.org/123") {
			t.Errorf("missing provenance: %+v", statement)
		}
	}
	if !strings.Contains(document.Tooling, "sha256:") || !strings.Contains(document.Tooling, "unresolved package identities: 1") {
		t.Errorf("missing snapshot provenance/coverage: %s", document.Tooling)
	}
	if strings.Contains(document.Tooling, "GLSA only") {
		t.Errorf("contradictory Bugzilla-enabled provenance: %s", document.Tooling)
	}
	output, err := execDiff(t, "--old-sbom", fixture.oldSBOM, "--new-sbom", fixture.newSBOM,
		"--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	var result diff.Result
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Tooling, "GLSA only") {
		t.Errorf("contradictory Bugzilla-enabled diff provenance: %s", result.Tooling)
	}
	if result.Summary.Fixed != 1 || result.Summary.Review != 1 || !strings.Contains(diff.FormatChangelog(result), "CVE-2026-33150") || strings.Contains(diff.FormatChangelog(result), "CVE-2026-99999") {
		t.Fatalf("candidate produced a false fix: %+v", result)
	}
	for _, entry := range result.Entries {
		if !strings.Contains(strings.Join(entry.Sources, ","), "bugzilla") {
			t.Errorf("lost candidate references: %+v", entry)
		}
	}
}

func TestBugzillaSnapshotValidationWithOSVDisabled(t *testing.T) {
	fixture := writeDiffFixture(t)
	path := filepath.Join(t.TempDir(), "invalid.json")
	writeTestFile(t, path, `{"schema_version":1,"complete":false}`)
	for _, command := range [][]string{
		{"generate", "--sbom", fixture.oldSBOM},
		{"diff", "--old-sbom", fixture.oldSBOM, "--new-sbom", fixture.newSBOM},
	} {
		cmd := NewRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(command, "--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", path))
		if err := cmd.Execute(); err == nil {
			t.Fatal("invalid snapshot accepted with OSV disabled")
		}
	}
}

func TestBugzillaVerboseIdentifiesUnresolvedReports(t *testing.T) {
	fixture := writeDiffFixture(t)
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, path)
	var logs bytes.Buffer
	previousOutput := log.Writer()
	previousLevel := slog.SetLogLoggerLevel(slog.LevelWarn)
	log.SetOutput(&logs)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		slog.SetLogLoggerLevel(previousLevel)
	})
	for _, verbose := range []bool{false, true} {
		logs.Reset()
		cmd := NewRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		args := []string{"generate", "--sbom", fixture.newSBOM, "--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", path}
		if verbose {
			args = append(args, "--verbose")
		}
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logs.String(), "bug_id=124") != verbose {
			t.Errorf("verbose=%t: missing or unexpected unresolved ID: %s", verbose, logs.String())
		}
		if verbose && !strings.Contains(logs.String(), `reason="summary does not identify exactly one package"`) {
			t.Errorf("unresolved reason missing: %s", logs.String())
		}
	}
}

func TestSyncBugzillaCommand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"bugs":[]}`))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	cmd := NewRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"sync-bugzilla", "--base-url", server.URL, "--output", path})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bugzilla.Load(path); err != nil || !strings.Contains(out.String(), "0 reports") {
		t.Fatalf("sync failed: %v / %s", err, out.String())
	}
}

func TestSyncBugzillaRejectsIncompleteEvidence(t *testing.T) {
	for _, test := range []struct {
		name, field string
		omit        bool
	}{
		{"missing aliases", "alias", true},
		{"null aliases", "alias", false},
		{"missing text", "text", true},
		{"null text", "text", false},
		{"missing count", "count", true},
		{"null count", "count", false},
		{"missing privacy", "is_private", true},
		{"null privacy", "is_private", false},
		{"missing status", "status", true},
		{"null status", "status", false},
		{"missing resolution", "resolution", true},
		{"missing see also", "see_also", true},
		{"missing URL", "url", true},
		{"missing duplicate target", "dupe_of", true},
		{"explicit empty values", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now().UTC()
			bug := map[string]any{
				"id": 123, "alias": []string{}, "summary": "sys-fs/fuse: security report",
				"product": bugzilla.Product, "component": bugzilla.Component,
				"status": "CONFIRMED", "resolution": "", "see_also": nil, "url": "", "dupe_of": nil,
				"creation_time": now, "last_change_time": now,
			}
			comment := map[string]any{"id": 1, "count": 0, "creation_time": now, "text": "", "is_private": false}
			fields := bug
			if test.field == "text" || test.field == "count" || test.field == "is_private" {
				fields = comment
			}
			if test.field != "" {
				if test.omit {
					delete(fields, test.field)
				} else {
					fields[test.field] = nil
				}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/comment") {
					_ = json.NewEncoder(w).Encode(map[string]any{"bugs": map[string]any{
						"123": map[string]any{"comments": []any{comment}},
					}})
					return
				}
				bugs := []any{}
				if r.URL.Query().Get("v1") == "0" {
					bugs = append(bugs, bug)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"bugs": bugs})
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "bugzilla.json")
			writeBugzillaSnapshot(t, path)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cmd := NewRootCmd()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs([]string{"sync-bugzilla", "--base-url", server.URL, "--output", path})
			err = cmd.Execute()
			if test.field == "" {
				if err != nil {
					t.Fatalf("explicit empty fields rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("incomplete evidence accepted")
			}
			current, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(current, original) {
				t.Fatalf("failed sync replaced existing snapshot: %v", err)
			}
		})
	}
}
