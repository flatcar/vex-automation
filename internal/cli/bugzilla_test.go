package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	snapshot := bugzilla.Snapshot{SchemaVersion: 2, BaseURL: bugzilla.DefaultBaseURL,
		Packages: []string{"sys-fs/fuse"}, Fetched: now,
		Bugs: []bugzilla.Bug{{ID: 123, Product: bugzilla.Product, Component: bugzilla.Component,
			Summary: "sys-fs/fuse: security report", Alias: []string{"CVE-2026-33150", "CVE-2026-99999"},
			Modified: now},
			{ID: 124, Product: bugzilla.Product, Component: bugzilla.Component,
				Summary: "ambiguous package", Alias: []string{}, Modified: now},
		}}
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
}

func TestSyncBugzillaInvalidOptionErrors(t *testing.T) {
	for _, test := range []struct {
		flag  string
		value string
		want  string
	}{
		{"--timeout", "-1s", "--timeout must be >= 0"},
		{"--max-age", "-1s", "--max-age must be >= 0"},
		{"--output", "", "--output must not be empty"},
	} {
		t.Run(test.flag, func(t *testing.T) {
			cmd := NewRootCmd()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs([]string{"sync-bugzilla", "--sbom", "unused.spdx.json", test.flag, test.value})
			if err := cmd.Execute(); err == nil || err.Error() != test.want {
				t.Fatalf("got %v, want %q", err, test.want)
			}
		})
	}
}

func TestSyncBugzillaDefaultSourceReusesCache(t *testing.T) {
	fixture := writeDiffFixture(t)
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, path)
	for _, baseURL := range []string{"", "///"} {
		t.Run("base-url="+baseURL, func(t *testing.T) {
			// Cancellation makes an accidental network refresh fail before HTTP.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			cmd := NewRootCmd()
			cmd.SetContext(ctx)
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs([]string{"sync-bugzilla", "--sbom", fixture.newSBOM, "--base-url", baseURL, "--output", path})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), "no requests") {
				t.Fatalf("default source cache was not reused: %s", output.String())
			}
		})
	}
}

func TestSyncBugzillaCacheNormalizesStoredSource(t *testing.T) {
	fixture := writeDiffFixture(t)
	for _, test := range []struct {
		stored    string
		requested string
		wantErr   bool
	}{
		{bugzilla.DefaultBaseURL + "/", bugzilla.DefaultBaseURL, false},
		{"https://mirror.invalid/bugzilla/", "https://mirror.invalid/bugzilla", false},
		{"https://BUGS.GENTOO.ORG/", bugzilla.DefaultBaseURL, false},
		{"HTTPS://MIRROR.invalid/Bugzilla/", "https://mirror.invalid/Bugzilla", false},
		{"https://mirror.invalid/bugzilla", "https://MIRROR.invalid/Bugzilla", true},
	} {
		t.Run(test.stored+"->"+test.requested, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bugzilla.json")
			writeBugzillaSnapshot(t, path)
			snapshot, _, err := bugzilla.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			snapshot.BaseURL = test.stored
			if err := snapshot.Save(path); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			cmd := NewRootCmd()
			cmd.SetContext(ctx)
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs([]string{"sync-bugzilla", "--sbom", fixture.newSBOM, "--base-url", test.requested, "--output", path})
			err = cmd.Execute()
			if test.wantErr {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("case-sensitive source path was reused: %v / %s", err, output.String())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), "no requests") {
				t.Fatalf("fresh covering cache was not reused: %s", output.String())
			}
		})
	}
}

func TestSyncBugzillaPolicyFailurePreservesCache(t *testing.T) {
	fixture := writeDiffFixture(t)
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd := NewRootCmd()
	cmd.SetContext(ctx)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"sync-bugzilla", "--sbom", fixture.newSBOM, "--output", path, "--max-age=0"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "bot policy") {
		t.Fatalf("public refresh was not rejected by policy: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("policy rejection changed the previous cache")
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

func TestBugzillaZeroUnresolvedProvenance(t *testing.T) {
	fixture := writeDiffFixture(t)
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, path)
	snapshot, _, err := bugzilla.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Bugs = snapshot.Bugs[:1]
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"generate", "--sbom", fixture.newSBOM},
		{"diff", "--old-sbom", fixture.oldSBOM, "--new-sbom", fixture.newSBOM},
	} {
		cmd := NewRootCmd()
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", path))
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(output.String(), "unresolved package identities: 0") {
			t.Errorf("%s omitted the zero unresolved count: %s", args[0], output.String())
		}
	}
}

func TestBugzillaCoverageErrorIdentifiesInventory(t *testing.T) {
	fixture := writeDiffFixture(t)
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, path)
	uncoveredSBOM := filepath.Join(t.TempDir(), "uncovered.json")
	writeTestFile(t, uncoveredSBOM, sbomJSON("stable-1.0.1", "pkg:ebuild/sys-libs/zlib@1.2.3"))
	_, err := execDiff(t, "--old-sbom", fixture.oldSBOM, "--new-sbom", uncoveredSBOM,
		"--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", path)
	if err == nil {
		t.Fatal("uncovered inventory accepted")
	}
	for _, detail := range []string{"/build/images/amd64-usr/stable-1.0.1/rootfs", "1 missing", "sys-libs/zlib"} {
		if !strings.Contains(err.Error(), detail) {
			t.Errorf("coverage error omitted %q: %v", detail, err)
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
		if verbose && !strings.Contains(logs.String(), `reason="expected a qualified package followed by colon and whitespace"`) {
			t.Errorf("unresolved reason missing: %s", logs.String())
		}
	}
}

func TestSyncBugzillaCommand(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if names := r.URL.Query()["summary"]; len(names) != 2 || names[0] != "sys-fs/fuse" || names[1] != "sys-libs/zlib" {
			t.Errorf("search does not cover both inventories: %v", names)
		}
		_, _ = w.Write([]byte(`{"bugs":[]}`))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	oldSBOM, newSBOM := filepath.Join(t.TempDir(), "old.json"), filepath.Join(t.TempDir(), "new.json")
	writeTestFile(t, oldSBOM, sbomJSON("old", "pkg:ebuild/sys-fs/fuse@3.17.0"))
	writeTestFile(t, newSBOM, sbomJSON("new", "pkg:ebuild/sys-fs/fuse@3.18.1", "pkg:ebuild/sys-libs/zlib@1.3.1"))
	for _, force := range []bool{false, false, true} {
		cmd := NewRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		args := []string{"sync-bugzilla", "--sbom", oldSBOM, "--sbom", newSBOM, "--base-url", server.URL, "--output", path}
		if force {
			args = append(args, "--max-age=0")
		}
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if _, _, err := bugzilla.Load(path); err != nil || !strings.Contains(out.String(), "0 reports") {
			t.Fatalf("sync failed: %v / %s", err, out.String())
		}
	}
	if requests != 2 {
		t.Fatalf("fresh cache should make no requests; total = %d, want 2", requests)
	}
}

func TestSyncBugzillaFailurePreservesCache(t *testing.T) {
	fixture := writeDiffFixture(t)
	for _, response := range []string{
		`{}`, `{"error":true,"message":"overloaded"}`,
		`{"bugs":[{"id":123,"summary":"sys-fs/fuse: issue"}]}`,
	} {
		t.Run(response, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("v1") != "0" {
					_, _ = w.Write([]byte(`{"bugs":[]}`))
				} else {
					_, _ = w.Write([]byte(response))
				}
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
			cmd.SetArgs([]string{"sync-bugzilla", "--sbom", fixture.oldSBOM, "--base-url", server.URL, "--output", path, "--max-age=0"})
			err = cmd.Execute()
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

func TestSyncBugzillaCacheRefresh(t *testing.T) {
	fixture := writeDiffFixture(t)
	for _, reason := range []string{"expired", "expanded", "different source", "legacy"} {
		t.Run(reason, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				_, _ = w.Write([]byte(`{"bugs":[]}`))
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "bugzilla.json")
			writeBugzillaSnapshot(t, path)
			snapshot, _, err := bugzilla.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			snapshot.BaseURL = server.URL
			switch reason {
			case "expired":
				snapshot.Fetched = time.Now().Add(-48 * time.Hour)
			case "expanded":
				snapshot.Packages = []string{"sys-libs/zlib"}
			case "different source":
				snapshot.BaseURL = bugzilla.DefaultBaseURL
			}
			if err := snapshot.Save(path); err != nil {
				t.Fatal(err)
			}
			if reason == "legacy" {
				writeTestFile(t, path, `{"schema_version":1}`)
			}
			cmd := NewRootCmd()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs([]string{"sync-bugzilla", "--sbom", fixture.newSBOM, "--base-url", server.URL, "--output", path})
			err = cmd.Execute()
			if reason == "legacy" {
				if err == nil || !strings.Contains(err.Error(), "--max-age=0") || requests != 0 {
					t.Fatalf("unusable cache should fail without requests: %v, requests=%d", err, requests)
				}
			} else if err != nil || requests != 1 {
				t.Fatalf("cache refresh: %v, requests=%d", err, requests)
			}
		})
	}
}

func TestSyncBugzillaSearchesOnlyNewPackages(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if names := r.URL.Query()["summary"]; len(names) != 1 || names[0] != "sys-libs/zlib" {
			t.Errorf("already cached packages were searched again: %v", names)
		}
		_, _ = w.Write([]byte(`{"bugs":[]}`))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, path)
	cached, _, err := bugzilla.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cached.BaseURL = server.URL
	if err := cached.Save(path); err != nil {
		t.Fatal(err)
	}
	sbomPath := filepath.Join(t.TempDir(), "expanded.json")
	writeTestFile(t, sbomPath, sbomJSON("expanded", "pkg:ebuild/sys-fs/fuse@3.18.1", "pkg:ebuild/sys-libs/zlib@1.3.1"))
	cmd := NewRootCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"sync-bugzilla", "--sbom", sbomPath, "--base-url", server.URL, "--output", path})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	extended, _, err := bugzilla.Load(path)
	if err != nil || requests != 1 || len(extended.Bugs) != len(cached.Bugs) ||
		len(extended.MissingPackages([]string{"sys-fs/fuse", "sys-libs/zlib"})) > 0 || !extended.Fetched.Equal(cached.Fetched) {
		t.Fatalf("cache extension lost evidence, scope or original age: %+v, requests=%d error=%v", extended, requests, err)
	}
}

func TestBugzillaRequiresInventoryCoverage(t *testing.T) {
	fixture := writeDiffFixture(t)
	path := filepath.Join(t.TempDir(), "bugzilla.json")
	writeBugzillaSnapshot(t, path)
	extra := filepath.Join(t.TempDir(), "extra.json")
	writeTestFile(t, extra, sbomJSON("extra", "pkg:ebuild/sys-libs/zlib@1.3.1"))
	for _, args := range [][]string{
		{"generate", "--sbom", extra},
		{"diff", "--old-sbom", extra, "--new-sbom", fixture.newSBOM},
		{"diff", "--old-sbom", fixture.oldSBOM, "--new-sbom", extra},
	} {
		cmd := NewRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--glsa-dir", fixture.glsaDir, "--osv=false", "--bugzilla-file", path))
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "does not cover") {
			t.Fatalf("uncovered inventory accepted: %v", err)
		}
	}
}

func TestSyncBugzillaRequiresEbuilds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.json")
	writeTestFile(t, path, sbomJSON("empty", "pkg:golang/example.org/module@1.0.0"))
	for _, args := range [][]string{nil, {"--sbom", path}} {
		cmd := NewRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append([]string{"sync-bugzilla", "--base-url", "http://127.0.0.1:1"}, args...))
		if err := cmd.Execute(); err == nil || strings.Contains(err.Error(), "connect") {
			t.Fatalf("missing inventory reached HTTP: %v", err)
		}
	}
}
