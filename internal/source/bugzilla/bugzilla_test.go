package bugzilla

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/flatcar/vex-automation/internal/vuln"
)

func testBug(id int, summary string, aliases ...string) Bug {
	return Bug{ID: id, Summary: summary, Alias: append([]string{}, aliases...), Product: Product, Component: Component,
		Modified: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

func testSnapshot(bugs ...Bug) Snapshot {
	return Snapshot{SchemaVersion: 2, BaseURL: DefaultBaseURL, Packages: []string{"dev-libs/openssl"},
		Fetched: time.Now().UTC(), Bugs: bugs}
}

func TestFetchRejectsPublicGentooSearches(t *testing.T) {
	for _, baseURL := range []string{
		"", DefaultBaseURL, "http://bugs.gentoo.org",
		"https://BUGS.GENTOO.ORG:443", "https://bugs.gentoo.org./bugzilla",
	} {
		t.Run(baseURL, func(t *testing.T) {
			// A cancelled context prevents network access even before the policy guard exists.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err := (&Client{BaseURL: baseURL}).Fetch(ctx, []string{"sys-fs/fuse"})
			if err == nil || !strings.Contains(err.Error(), "bot policy") || !strings.Contains(err.Error(), "--base-url") {
				t.Fatalf("public search was not rejected by policy before HTTP: %v", err)
			}
		})
	}
}

func TestFetchRejectsNonASCIIHosts(t *testing.T) {
	for _, baseURL := range []string{
		"https://bugs\u3002gentoo.org", "https://\uff42\uff55\uff47\uff53.gentoo.org",
		"https://\u0130.mirror.invalid",
	} {
		t.Run(baseURL, func(t *testing.T) {
			snapshot := testSnapshot(testBug(123, "dev-libs/openssl: issue"))
			snapshot.BaseURL = baseURL
			if err := snapshot.Validate(); err != nil {
				t.Fatalf("offline snapshot URL was restricted: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err := (&Client{BaseURL: baseURL}).Fetch(ctx, []string{"sys-fs/fuse"})
			if err == nil || !strings.Contains(err.Error(), "ASCII hostname") {
				t.Fatalf("non-ASCII acquisition hostname was not rejected before HTTP: %v", err)
			}
		})
	}
}

func TestFetchScopesAndPaginatesSearches(t *testing.T) {
	var names []string
	for index := range 26 {
		names = append(names, fmt.Sprintf("dev-libs/package%d", index))
	}
	names[0] = "acct-user/_service"
	names[1] = "custom/pkg"
	names[2] = "Custom/pkg"
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		query := r.URL.Query()
		if r.URL.Path != "/rest/bug" || query.Get("product") != Product || query.Get("component") != Component ||
			query.Has("status") || query.Has("resolution") || query.Has("offset") {
			t.Errorf("unexpected request: %s", r.URL)
		}
		if len(query["summary"]) == 0 || len(query["summary"]) > packageBatchSize {
			t.Errorf("unscoped or oversized search: %v", query["summary"])
		}
		if query.Get("short_desc_type") != "anywordssubstr" {
			t.Errorf("package search does not explicitly select OR: %s", r.URL)
		}
		for _, name := range query["summary"] {
			if !slices.Contains(names, name) {
				t.Errorf("unexpected package: %s", name)
			}
		}
		if strings.Contains(query.Get("include_fields"), "comment") {
			t.Error("comments requested")
		}
		bugs := []Bug{}
		if query.Get("v1") == "0" {
			bugs = append(bugs, testBug(123, names[0]+": issue"))
		} else if query.Get("v1") != "123" {
			t.Errorf("cursor = %s", query.Get("v1"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"bugs": bugs})
	}))
	defer server.Close()
	snapshot, err := (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), append(names, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	if requests != 4 || len(snapshot.Bugs) != 1 || len(snapshot.Packages) != 26 {
		t.Fatalf("capped pages or overlapping batches lost data: requests=%d snapshot=%+v", requests, snapshot)
	}
}

func TestFetchRejectsUnscopedAndIncompleteSearches(t *testing.T) {
	for _, response := range []string{
		`{}`, `{"bugs":null}`, `{"error":true,"message":"denied"}`,
		`{"bugs":[],"faults":[{"id":123}]}`, `{"bugs":[]} trailing`,
	} {
		t.Run(response, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(response))
			}))
			defer server.Close()
			client := Client{BaseURL: server.URL, interval: time.Nanosecond}
			if _, err := client.Fetch(t.Context(), []string{"sys-fs/fuse"}); err == nil {
				t.Fatal("incomplete search accepted")
			}
		})
	}
	client := Client{BaseURL: "http://127.0.0.1:1"}
	if _, err := client.Fetch(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "package scope") {
		t.Fatalf("unscoped search was not rejected before HTTP: %v", err)
	}
}

func TestFetchKeepsNewestOverlappingReport(t *testing.T) {
	older := testBug(123, "dev-libs/libz: issue", "CVE-2026-1234")
	newer := testBug(123, "dev-libs/libz: corrected issue", "CVE-2026-5678")
	newer.Modified = older.Modified.Add(time.Minute)
	for _, reports := range [][]Bug{{older, newer}, {newer, older}} {
		t.Run(reports[0].Alias[0], func(t *testing.T) {
			batch := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				bugs := []Bug{}
				if r.URL.Query().Get("v1") == "0" {
					bugs = append(bugs, reports[batch])
					batch++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"bugs": bugs})
			}))
			defer server.Close()
			names := []string{"dev-libs/lib", "dev-libs/libz"}
			for index := range 24 {
				names = append(names, fmt.Sprintf("dev-libs/liba%d", index))
			}
			snapshot, err := (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), names)
			if err != nil {
				t.Fatal(err)
			}
			if batch != 2 || len(snapshot.Bugs) != 1 || snapshot.Bugs[0].Summary != newer.Summary ||
				!slices.Equal(snapshot.Bugs[0].Alias, newer.Alias) || !snapshot.Bugs[0].Modified.Equal(newer.Modified) {
				t.Fatalf("newest overlapping metadata lost: %+v", snapshot)
			}
		})
	}
}

func TestFetchReservesRequestBudgetForRemainingBatches(t *testing.T) {
	var names []string
	for index := range maxRequests*packageBatchSize + 1 {
		names = append(names, fmt.Sprintf("dev-libs/package%d", index))
	}
	for _, test := range []struct {
		name        string
		packages    []string
		requests    int32
		wantErr     string
		firstHasHit bool
	}{
		{"over budget", names, 0, "(requests made: 0; batches pending: 101; packages: 2501)", false},
		{"empty results at limit", names[:len(names)-1], maxRequests, "", false},
		{"duplicates do not consume batches", slices.Repeat(names[:1], len(names)), 1, "", false},
		{"first hit makes remaining batches impossible", names[:len(names)-1], 1, "(requests made: 1; batches pending: 100; packages: 2500)", true},
		{"one extra page fits at limit", names[:(maxRequests-1)*packageBatchSize], maxRequests, "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 1 && test.firstHasHit {
					_ = json.NewEncoder(w).Encode(map[string]any{"bugs": []Bug{testBug(123, "dev-libs/package0: issue")}})
					return
				}
				_, _ = w.Write([]byte(`{"bugs":[]}`))
			}))
			defer server.Close()
			_, err := (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), test.packages)
			if (err != nil) != (test.wantErr != "") || requests.Load() != test.requests {
				t.Fatalf("requests=%d, error=%v; want requests=%d, error=%q", requests.Load(), err, test.requests, test.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("budget error omitted search context: %v; want %q", err, test.wantErr)
			}
		})
	}
}

func TestFetchRejectsRepeatedPages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"bugs": []Bug{testBug(123, "sys-fs/fuse: issue")}})
	}))
	defer server.Close()
	_, err := (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), []string{"sys-fs/fuse"})
	if err == nil || !strings.Contains(err.Error(), "did not advance") {
		t.Fatalf("repeated page accepted: %v", err)
	}
}

func TestSearchDownloadBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"bugs":[]}`))
	}))
	defer server.Close()
	if _, _, err := searchPage(t.Context(), server.URL, 5); err == nil {
		t.Fatal("download budget ignored")
	}
}

func TestFetchStopsAtExhaustedDownloadBudget(t *testing.T) {
	var names []string
	for index := range 2*packageBatchSize + 1 {
		names = append(names, fmt.Sprintf("dev-libs/package%d", index))
	}
	for _, test := range []struct {
		name         string
		packages     []string
		bugs         []Bug
		remaining    int
		wantErr      bool
		wantRequests int
	}{
		{"next batch", names, []Bug{}, 0, true, 1},
		{"next page", names[:1], []Bug{testBug(123, names[0]+": issue")}, 0, true, 1},
		{"completed search", names[:1], []Bug{}, 0, false, 1},
		{"insufficient next page", names[:1], []Bug{testBug(123, names[0]+": issue")}, 10, true, 1},
		{"insufficient pending batches", names, []Bug{}, 20, true, 1},
		{"exact pending batches", names, []Bug{}, 22, false, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(map[string]any{"bugs": test.bugs})
			if err != nil {
				t.Fatal(err)
			}
			body := string(data) + strings.Repeat(" ", maxSnapshotBytes-len(data)-test.remaining)
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 1 {
					_, _ = fmt.Fprint(w, body)
				} else {
					_, _ = fmt.Fprint(w, `{"bugs":[]}`)
				}
			}))
			defer server.Close()
			_, err = (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), test.packages)
			if (err != nil) != test.wantErr || requests.Load() != int32(test.wantRequests) {
				t.Fatalf("requests=%d error=%v, want %d requests and error=%t", requests.Load(), err, test.wantRequests, test.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "download budget") {
				t.Fatalf("missing budget diagnostic: %v", err)
			}
		})
	}
}

func TestFetchStopsOnUpstreamFailure(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(status)
			}))
			defer server.Close()
			_, err := (&Client{BaseURL: server.URL}).Fetch(t.Context(), []string{"sys-fs/fuse"})
			if err == nil || requests != 1 || !strings.Contains(err.Error(), "3600") {
				t.Fatalf("failed search was retried or lost context: requests=%d error=%v", requests, err)
			}
		})
	}
	client := Client{BaseURL: "http://127.0.0.1:1"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Fetch(ctx, []string{"sys-fs/fuse"}); err == nil {
		t.Fatal("canceled fetch succeeded")
	}
}

func TestFetchRejectsRedirects(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/rest/bug" {
			http.Redirect(w, r, "/redirected", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"bugs":[]}`))
	}))
	defer server.Close()
	_, err := (&Client{BaseURL: server.URL}).Fetch(t.Context(), []string{"sys-fs/fuse"})
	if err == nil || requests.Load() != 1 || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("redirect bypassed request pacing: requests=%d error=%v", requests.Load(), err)
	}
}

func TestFetchDoesNotReplayFailedRequests(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch requests.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{"bugs": []Bug{testBug(123, "sys-fs/fuse: issue")}})
		case 2:
			connection, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("hijacking failed request: %v", err)
				return
			}
			if err := connection.Close(); err != nil {
				t.Errorf("closing failed request: %v", err)
			}
		default:
			_, _ = w.Write([]byte(`{"bugs":[]}`))
		}
	}))
	defer server.Close()
	_, err := (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), []string{"sys-fs/fuse"})
	if err == nil || requests.Load() != 2 {
		t.Fatalf("failed request was replayed: requests=%d error=%v", requests.Load(), err)
	}
}

func TestFetchPacesRequestsAndCancelsWait(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"bugs": []Bug{testBug(123, "sys-fs/fuse: issue")}})
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, err := (&Client{BaseURL: server.URL}).Fetch(ctx, []string{"sys-fs/fuse"})
	if err == nil || requests.Load() != 1 {
		t.Fatalf("pacing or cancellation failed: requests=%d error=%v", requests.Load(), err)
	}
}

func TestFetchBoundsRequestCount(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		_ = json.NewEncoder(w).Encode(map[string]any{"bugs": []Bug{testBug(requests, "sys-fs/fuse: issue")}})
	}))
	defer server.Close()
	_, err := (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), []string{"sys-fs/fuse"})
	if err == nil || requests != maxRequests || !strings.Contains(err.Error(), "requests") {
		t.Fatalf("request budget ignored: requests=%d error=%v", requests, err)
	}
}

func TestSnapshotValidation(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Snapshot)
	}{
		{"legacy schema", func(s *Snapshot) { s.SchemaVersion = 1 }},
		{"malformed base URL", func(s *Snapshot) { s.BaseURL = "http://[" }},
		{"empty base URL", func(s *Snapshot) { s.BaseURL = "" }},
		{"missing URL host", func(s *Snapshot) { s.BaseURL = "https:///gentoo" }},
		{"port-only URL host", func(s *Snapshot) { s.BaseURL = "https://:443" }},
		{"unsupported URL scheme", func(s *Snapshot) { s.BaseURL = "ftp://example.org" }},
		{"URL user information", func(s *Snapshot) { s.BaseURL = "https://reader@example.org" }},
		{"URL query", func(s *Snapshot) { s.BaseURL = "https://example.org?format=json" }},
		{"URL fragment", func(s *Snapshot) { s.BaseURL = "https://example.org#fragment" }},
		{"empty URL query", func(s *Snapshot) { s.BaseURL = "https://example.org?" }},
		{"empty URL fragment", func(s *Snapshot) { s.BaseURL = "https://example.org#" }},
		{"missing package scope", func(s *Snapshot) { s.Packages = nil }},
		{"invalid package scope", func(s *Snapshot) { s.Packages = []string{"not a package"} }},
		{"missing fetch time", func(s *Snapshot) { s.Fetched = time.Time{} }},
		{"missing reports", func(s *Snapshot) { s.Bugs = nil }},
		{"duplicate reports", func(s *Snapshot) { s.Bugs = append(s.Bugs, s.Bugs[0]) }},
		{"wrong scope", func(s *Snapshot) { s.Bugs[0].Product = "Other" }},
		{"missing aliases", func(s *Snapshot) { s.Bugs[0].Alias = nil }},
		{"missing modified time", func(s *Snapshot) { s.Bugs[0].Modified = time.Time{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot := testSnapshot(testBug(123, "dev-libs/openssl: issue"))
			test.mutate(&snapshot)
			if err := snapshot.Validate(); err == nil {
				t.Fatal("unusable snapshot accepted")
			} else if test.name == "legacy schema" && !strings.Contains(err.Error(), "--max-age=0") {
				t.Fatalf("migration guidance would reuse the incompatible cache: %v", err)
			}
		})
	}
}

func TestReportValidationDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Bug)
		detail string
	}{
		{"missing title", func(bug *Bug) { bug.Summary = "" }, "missing summary"},
		{"missing aliases", func(bug *Bug) { bug.Alias = nil }, "missing aliases"},
		{"wrong scope", func(bug *Bug) { bug.Product = "Other" }, `product "Other"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			bug := testBug(123, "dev-libs/openssl: issue")
			test.mutate(&bug)
			err := validateBugs([]Bug{bug})
			if err == nil || !strings.Contains(err.Error(), "123") || !strings.Contains(err.Error(), test.detail) {
				t.Fatalf("validation did not identify report and failure: %v", err)
			}
		})
	}
}

func TestSnapshotValidationDiagnostics(t *testing.T) {
	for _, test := range []struct {
		detail string
		mutate func(*Snapshot)
	}{
		{"missing fetch time", func(snapshot *Snapshot) { snapshot.Fetched = time.Time{} }},
		{"missing package scope", func(snapshot *Snapshot) { snapshot.Packages = nil }},
		{"missing reports", func(snapshot *Snapshot) { snapshot.Bugs = nil }},
	} {
		t.Run(test.detail, func(t *testing.T) {
			snapshot := testSnapshot(testBug(123, "dev-libs/openssl: issue"))
			test.mutate(&snapshot)
			err := snapshot.Validate()
			if err == nil || err.Error() != "bugzilla: "+test.detail {
				t.Fatalf("validation did not identify missing field: %v", err)
			}
		})
	}
}

func TestSnapshotRoundTripAndFailedSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "snapshot.json")
	snapshot := testSnapshot(testBug(123, "dev-libs/openssl: issue"))
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("new public snapshot is not readable: %v / %v", info, err)
		}
	}
	loaded, digest, err := Load(path)
	if err != nil || len(digest) != 64 || len(loaded.Bugs) != 1 {
		t.Fatalf("load: %+v %q %v", loaded, digest, err)
	}
	if !slices.Equal(loaded.MissingPackages([]string{"dev-libs/openssl", "sys-libs/zlib"}), []string{"sys-libs/zlib"}) {
		t.Fatal("snapshot coverage is not inventory-specific")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, oversized := range []bool{false, true} {
		candidate := testSnapshot(testBug(123, "dev-libs/openssl: issue"))
		if oversized {
			candidate.Bugs[0].Summary = strings.Repeat("x", maxSnapshotBytes)
		} else {
			candidate.SchemaVersion = 1
		}
		if err := candidate.Save(path); err == nil {
			t.Fatal("invalid or oversized snapshot saved")
		}
		current, err := os.ReadFile(path)
		if err != nil || string(current) != string(original) {
			t.Fatal("failed save changed the existing snapshot")
		}
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary snapshot left behind: %v / %v", entries, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := snapshot.Save(path); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("permissions not preserved: %v / %v", info, err)
		}
	}
}

func TestMissingDuplicateFieldRejectsFetchAndSnapshot(t *testing.T) {
	data, err := json.Marshal(testSnapshot(testBug(123, "dev-libs/openssl: issue")))
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), `,"dupe_of":null`, "", 1))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v1") != "0" {
			_, _ = w.Write([]byte(`{"bugs":[]}`))
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	_, err = (&Client{BaseURL: server.URL, interval: time.Nanosecond}).Fetch(t.Context(), []string{"dev-libs/openssl"})
	if err == nil || !strings.Contains(err.Error(), "dupe_of") {
		t.Errorf("incomplete duplicate metadata accepted by fetch: %v", err)
	}
	path := filepath.Join(t.TempDir(), "incomplete.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dupe_of") {
		t.Errorf("incomplete duplicate metadata accepted by load: %v", err)
	}
}

func TestSnapshotExtensionKeepsNewerReportMetadata(t *testing.T) {
	previous := testSnapshot(testBug(123, "dev-libs/openssl: old issue"), testBug(124, "dev-libs/openssl: another issue"))
	current := testSnapshot(testBug(123, "sys-libs/zlib: updated scope"))
	current.Packages = []string{"sys-libs/zlib"}
	current.Extend(previous)
	if len(current.Bugs) != 2 || current.Bugs[0].Summary != "sys-libs/zlib: updated scope" ||
		len(current.MissingPackages([]string{"dev-libs/openssl", "sys-libs/zlib"})) > 0 || !current.Fetched.Equal(previous.Fetched) {
		t.Fatalf("extension replaced newer evidence or lost the original scope/age: %+v", current)
	}
}

func TestSnapshotExtensionKeepsNewerCachedMetadata(t *testing.T) {
	previous := testSnapshot(testBug(123, "sys-libs/zlib: corrected scope", "CVE-2026-5678"))
	current := testSnapshot(testBug(123, "dev-libs/openssl: stale scope", "CVE-2026-1234"))
	previous.Bugs[0].Modified = current.Bugs[0].Modified.Add(time.Minute)
	current.Extend(previous)
	if len(current.Bugs) != 1 || current.Bugs[0].Summary != previous.Bugs[0].Summary ||
		!slices.Equal(current.Bugs[0].Alias, previous.Bugs[0].Alias) || !current.Fetched.Equal(previous.Fetched) {
		t.Fatalf("expansion discarded newer cached metadata or renewed its age: %+v", current)
	}
}

func TestPackageTitleContract(t *testing.T) {
	for _, test := range []struct{ summary, name string }{
		{"sys-libs/zlib: out-of-bounds read and write", "sys-libs/zlib"},
		{"custom/pkg: issue", "custom/pkg"},
		{"Custom/pkg: issue", "Custom/pkg"},
		{"_custom/pkg: issue", "_custom/pkg"},
		{"custom.tools/pkg: issue", "custom.tools/pkg"},
		{"media-fonts/font-bh-100dpi: vulnerability", "media-fonts/font-bh-100dpi"},
		{"<media-fonts/font-bh-100dpi-1.0-r2: issue", "media-fonts/font-bh-100dpi"},
		{"<dev-libs/openssl-{3.5.10,4.1.1}: vulnerabilities", "dev-libs/openssl"},
		{"<dev-libs/openssl-3.5.9:0/3: issue", "dev-libs/openssl"},
		{"dev-libs/libsigc++: issue", "dev-libs/libsigc++"},
		{"acct-user/_service: issue", "acct-user/_service"},
		{"dev-libs/openssl:0/3: issue", "dev-libs/openssl"},
		{"dev-libs/openssl: issue", "dev-libs/openssl"},
		{"dev-libs/openssl: CVE-2026-1234, CVE-2026-5678", "dev-libs/openssl"},
		{"dev-libs/openssl: (CVE-2026-1234, CVE-2026-5678)", "dev-libs/openssl"},
	} {
		t.Run(test.summary, func(t *testing.T) {
			name, reason := packageFromSummary(test.summary)
			if name != test.name || reason != "" {
				t.Fatalf("got %q (%s), want %q", name, reason, test.name)
			}
		})
	}
}

func TestUnsupportedTitlesRemainUnresolved(t *testing.T) {
	for _, summary := range []string{
		"unknown report",
		"sys-libs/zlib: out-of-bounds read/write",
		"dev-libs/openssl and libressl: issue",
		"<media-libs/gst-plugins-{bad,base}-1.26.11: issue",
		"<dev-db/mysql-8.0.x: issue",
		"<dev-libs/openssl: issue",
		"<dev-libs/openssl- {3.4.8,3.5.9}: issue",
		"dev-libs/openssl: affects OpenSSL in stable branches and LibreSSL",
		"dev-libs/openssl: OpenSSL and TLS certificate validation issue",
		"dev-libs/openssl: affects OpenSSL (stable) and LibreSSL",
		"dev-libs/openssl: see dev-libs/libressl",
		"dev-libs/openssl: see acct-user/_service",
		"dev-libs/openssl: see custom/pkg",
		"dev-libs/openssl: see Custom/pkg",
		"dev-libs/openssl: see _custom/pkg",
		"dev-libs/openssl: see https://example.org/advisory",
		"dev-libs/openssl: OpenSSL versions before 3.0 and LibreSSL",
		"dev-libs/openssl: openssl/libressl security vulnerabilities",
		"dev-libs/openssl: CVE-2026-1234 in libressl and CVE-2026-5678 in curl",
		"dev-libs/openssl: CVE-2026-1234 (in libressl), CVE-2026-5678 (in curl)",
		"dev-libs/openssl: CVE-2026-1234(in libressl)",
		"dev-libs/openssl: CVE-2026-1234 [in libressl]",
		"dev-libs/openssl: CVE-2026-1234 only in LibreSSL",
		"dev-libs/openssl: CVE-2026-1234 (only in LibreSSL)",
		"dev-libs/openssl: CVE-2026-1234 [only in LibreSSL]",
		"dev-libs/openssl: CVE-2026-1234 for curl",
		"dev-libs/openssl: CVE-2026-1234 (for curl)",
		"dev-libs/openssl: CVE-2026-1234 [only for curl]",
		"dev-libs/openssl: CVE-2026-1234 is in libressl",
		"dev-libs/openssl: CVE-2026-1234 is only for LibreSSL",
		"dev-libs/openssl: CVE-2026-1234 (is only in libressl)",
	} {
		t.Run(summary, func(t *testing.T) {
			if name, reason := packageFromSummary(summary); name != "" || reason == "" {
				t.Fatalf("unsupported scope accepted: %q / %q", name, reason)
			}
		})
	}
}

func TestMatchKeepsExactVersionsAndSeparateCVEs(t *testing.T) {
	first := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl", Version: "1", PURL: "pkg:ebuild/dev-libs/openssl@1"}
	second := first
	second.Version, second.PURL = "99", "pkg:ebuild/dev-libs/openssl@99"
	matcher := testSnapshot(
		testBug(123, "<dev-libs/openssl-{3.5.10,4.1.1}: issue", "CVE-2026-1234", "CVE-2026-5678"),
		testBug(124, "dev-libs/openssl: another issue"),
		testBug(125, "dev-libs/openssl and libressl: issue"),
	).Prepare()
	findings := matcher.Match([]sbom.Package{first, second})
	if len(findings) != 6 || len(matcher.Unresolved) != 1 || len(matcher.Match(nil)) != 0 {
		t.Fatalf("findings=%+v unresolved=%+v", findings, matcher.Unresolved)
	}
	for _, finding := range findings {
		if finding.Status != vuln.StatusUnderInvestigation || !finding.Candidate || !strings.Contains(finding.Note, "https://bugs.gentoo.org/") {
			t.Errorf("unexpected verdict: %+v", finding)
		}
	}
	if findings[len(findings)-1].CVE != "GENTOO-BUG-124" {
		t.Fatalf("missing namespaced fallback: %+v", findings)
	}
}

func TestMatchUsesSourceEvidenceURLs(t *testing.T) {
	for _, test := range []struct{ baseURL, reference string }{
		{DefaultBaseURL, "https://bugs.gentoo.org/123"},
		{"https://mirror.example.org", "https://mirror.example.org/show_bug.cgi?id=123"},
		{"https://mirror.example.org/bugzilla/", "https://mirror.example.org/bugzilla/show_bug.cgi?id=123"},
	} {
		t.Run(test.baseURL, func(t *testing.T) {
			snapshot := testSnapshot(testBug(123, "dev-libs/openssl: issue"))
			snapshot.BaseURL = test.baseURL
			findings := snapshot.Prepare().Match([]sbom.Package{{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl"}})
			if len(findings) != 1 || !strings.HasPrefix(findings[0].Note, test.reference+": ") {
				t.Fatalf("incorrect source evidence URL: %+v", findings)
			}
		})
	}
}

func TestMatchDecodesInstalledEbuildNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sbom.json")
	const purl = "pkg:ebuild/dev-libs/libsigc%2B%2B@3.0"
	if err := os.WriteFile(path, []byte(`{"spdxVersion":"SPDX-2.3","packages":[{
		"name":"libsigc++","versionInfo":"3.0","externalRefs":[
			{"referenceType":"purl","referenceLocator":"`+purl+`"}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	document, err := sbom.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	matcher := testSnapshot(testBug(123, "dev-libs/libsigc++: issue")).Prepare()
	findings := matcher.Match(document.Ebuilds)
	if len(findings) != 1 || len(matcher.Unresolved) != 0 || findings[0].Package.PURL != purl {
		t.Fatalf("lost encoded package identity: %+v", findings)
	}
}

func TestDuplicateChainDepthRetainsFallback(t *testing.T) {
	for _, length := range []int{32, 33, 8000} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			bugs := make([]Bug, length)
			for index := range bugs {
				bugs[index] = testBug(index+1, "dev-libs/openssl: issue")
				if index > 0 {
					bugs[index-1].DuplicateOf = &bugs[index].ID
				}
			}
			// Early aliases cannot replace validation of the rest of an inherited chain.
			bugs[1].Alias = []string{"CVE-2026-1234"}
			bugs[length-1].Alias = []string{"CVE-2026-1234"}
			reports := testSnapshot(bugs...).Prepare().reports
			expected := "CVE-2026-1234"
			if length > 32 {
				expected = "GENTOO-BUG-1"
			}
			if !slices.Equal(reports[0].vulnerabilityIDs, []string{expected}) {
				t.Errorf("chain identity = %v, want %s", reports[0].vulnerabilityIDs, expected)
			}
			for _, index := range []int{1, length - 32, length - 1} {
				if !slices.Equal(reports[index].vulnerabilityIDs, []string{"CVE-2026-1234"}) {
					t.Errorf("lost direct or bounded-chain alias at %d: %v", index, reports[index].vulnerabilityIDs)
				}
			}
		})
	}
}

func TestDuplicateAliasesStayWithinPackageScope(t *testing.T) {
	pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl"}
	canonical := testBug(123, "dev-libs/openssl: issue", "CVE-2026-1234")
	duplicate := testBug(124, "dev-libs/openssl: duplicate")
	duplicate.DuplicateOf = &canonical.ID
	chain := testBug(125, "dev-libs/openssl: duplicate")
	chain.DuplicateOf = &duplicate.ID
	unique := testBug(126, "dev-libs/openssl: issue", "CVE-2026-5678")
	unique.DuplicateOf = &canonical.ID
	findings := testSnapshot(canonical, duplicate, chain, unique).Prepare().Match([]sbom.Package{pkg})
	if len(findings) != 4 {
		t.Fatalf("duplicate evidence lost: %+v", findings)
	}
	for _, finding := range findings {
		expected := "CVE-2026-1234"
		if finding.RefID == "126" {
			expected = "CVE-2026-5678"
		}
		if finding.CVE != expected {
			t.Errorf("wrong duplicate identity: %+v", finding)
		}
	}

	for _, summary := range []string{"sys-libs/zlib: issue", "unknown report"} {
		target := testBug(123, summary, "CVE-2026-1234")
		candidates := testSnapshot(target, duplicate).Prepare().Match([]sbom.Package{pkg})
		if len(candidates) != 1 || candidates[0].CVE != "GENTOO-BUG-124" {
			t.Fatalf("inferred identity across package scope: %+v", candidates)
		}
	}
	for _, target := range []int{124, 999} {
		duplicate.DuplicateOf = &target
		candidates := testSnapshot(duplicate).Prepare().Match([]sbom.Package{pkg})
		if len(candidates) != 1 || candidates[0].CVE != "GENTOO-BUG-124" {
			t.Fatalf("missing/cyclic duplicate lost uncertainty: %+v", candidates)
		}
	}
}

func TestDuplicateCyclesPreserveDirectCVEsOnly(t *testing.T) {
	pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl"}
	canonical := testBug(123, "dev-libs/openssl: issue", "CVE-2026-1234")
	duplicate := testBug(124, "dev-libs/openssl: duplicate")
	duplicate.DuplicateOf = &canonical.ID
	canonical.DuplicateOf = &duplicate.ID
	for _, bugs := range [][]Bug{{duplicate, canonical}, {canonical, duplicate}} {
		findings := testSnapshot(bugs...).Prepare().Match([]sbom.Package{pkg})
		if len(findings) != 2 {
			t.Fatalf("cyclic reports lost: %+v", findings)
		}
		for _, finding := range findings {
			expected := "CVE-2026-1234"
			if finding.RefID == "124" {
				expected = "GENTOO-BUG-124"
			}
			if finding.CVE != expected {
				t.Errorf("cycle altered direct or inherited evidence: %+v", finding)
			}
		}

	}
}

func TestDuplicateChainRequiresConsistentCVEs(t *testing.T) {
	pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl"}
	for _, test := range []struct {
		name     string
		aliases  []string
		expected []string
	}{
		{"conflicting identities", []string{"CVE-2026-9999"}, []string{"GENTOO-BUG-125"}},
		{"same identities in different order", []string{"CVE-2026-5678", "CVE-2026-1234", "CVE-2026-1234"}, []string{"CVE-2026-1234", "CVE-2026-5678"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			canonical := testBug(123, "dev-libs/openssl: issue", test.aliases...)
			intermediate := testBug(124, "dev-libs/openssl: duplicate", "CVE-2026-1234", "CVE-2026-5678")
			intermediate.DuplicateOf = &canonical.ID
			duplicate := testBug(125, "dev-libs/openssl: duplicate")
			duplicate.DuplicateOf = &intermediate.ID
			for _, bugs := range [][]Bug{{duplicate, intermediate, canonical}, {canonical, intermediate, duplicate}} {
				findings := testSnapshot(bugs...).Prepare().Match([]sbom.Package{pkg})
				var inherited []string
				var direct []string
				for _, finding := range findings {
					if finding.RefID == "125" {
						inherited = append(inherited, finding.CVE)
					}
					if finding.RefID == "124" {
						direct = append(direct, finding.CVE)
					}
				}
				if !slices.Equal(inherited, test.expected) {
					t.Errorf("inherited identities = %v, want %v", inherited, test.expected)
				}
				if !slices.Equal(direct, []string{"CVE-2026-1234", "CVE-2026-5678"}) {
					t.Errorf("direct aliases changed: %v", direct)
				}
			}
		})
	}
}
