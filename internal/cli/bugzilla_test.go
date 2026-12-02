package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		Bugs: []bugzilla.Bug{{ID: 123, Product: bugzilla.Product, Component: bugzilla.Component,
			Summary: "sys-fs/fuse: security report", Alias: []string{"CVE-2026-33150", "CVE-2026-99999"},
			Created: now, Modified: now, Comments: []bugzilla.Comment{}},
			{ID: 124, Product: bugzilla.Product, Component: bugzilla.Component,
				Summary: "ambiguous package", Created: now, Modified: now, Comments: []bugzilla.Comment{}},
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
	output, err := execDiff(t, "--old-sbom", fixture.oldSBOM, "--new-sbom", fixture.newSBOM,
		"--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	var result diff.Result
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatal(err)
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
