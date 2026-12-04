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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/flatcar/vex-automation/internal/vuln"
	"github.com/hashicorp/go-retryablehttp"
)

func testBug(id int, summary string, aliases ...string) Bug {
	return Bug{ID: id, Summary: summary, Status: "CONFIRMED", Alias: append([]string{}, aliases...), Product: Product, Component: Component, Comments: []Comment{},
		Created: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Modified: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
}

func testSnapshot(bugs ...Bug) Snapshot {
	now := time.Now().UTC()
	return Snapshot{SchemaVersion: 1, BaseURL: DefaultBaseURL, Product: Product, Component: Component,
		Started: now, Completed: now, Complete: true, Bugs: bugs}
}

func TestFetchFollowsCappedPagesAndIncludesClosedBugs(t *testing.T) {
	var calls atomic.Int32
	bug := testBug(123, "<dev-libs/openssl-{3.5.10,4.1.1}: vulnerabilities", "CVE-2026-1234")
	bug.Status, bug.Resolution = "RESOLVED", "FIXED"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.Contains(r.URL.Path, "/comment") {
			_ = json.NewEncoder(w).Encode(map[string]any{"bugs": map[string]any{
				"123": map[string]any{"comments": []Comment{{ID: 1, Count: 0, Created: bug.Created, Text: "upstream context"}}},
			}})
			return
		}
		q := r.URL.Query()
		if q.Get("product") != Product || q.Get("component") != Component || q.Has("bug_status") || q.Has("status") {
			t.Errorf("incorrect scope: %v", q)
		}
		bugs := []Bug{}
		if q.Get("v1") == "0" {
			bugs = append(bugs, bug)
		} else if q.Get("v1") != "123" {
			t.Errorf("cursor = %s, want 123 after capped page", q.Get("v1"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"bugs": bugs})
	}))
	defer server.Close()
	snapshot, err := (&Client{BaseURL: server.URL}).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 || len(snapshot.Bugs) != 1 || snapshot.Bugs[0].Resolution != "FIXED" || snapshot.Bugs[0].Comments[0].Text != "upstream context" {
		t.Fatalf("unexpected snapshot: %+v (calls %d)", snapshot, calls.Load())
	}
}

func TestFetchRejectsIncompleteResponses(t *testing.T) {
	for _, response := range []string{
		`{}`, `{"bugs":null}`, `{"error":true,"message":"denied"}`,
		`{"bugs":[],"faults":[{"id":123}]}`, `{"bugs":[]} trailing`,
	} {
		t.Run(response, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(response))
			}))
			defer server.Close()
			if _, err := (&Client{BaseURL: server.URL}).Fetch(t.Context()); err == nil {
				t.Fatal("expected malformed/incomplete response to fail")
			}
		})
	}
}

func TestFetchMissingCommentsAndRepeatedPagesFail(t *testing.T) {
	for _, missingComments := range []bool{false, true} {
		t.Run(map[bool]string{false: "repeated page", true: "missing comments"}[missingComments], func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/comment") {
					_, _ = w.Write([]byte(`{"bugs":{}}`))
					return
				}
				bugs := []Bug{}
				if !missingComments || r.URL.Query().Get("v1") == "0" {
					bugs = append(bugs, testBug(123, "sys-fs/fuse: issue"))
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"bugs": bugs})
			}))
			defer server.Close()
			if _, err := (&Client{BaseURL: server.URL}).Fetch(t.Context()); err == nil {
				t.Fatal("expected incomplete collection to fail")
			}
		})
	}
}

func TestFetchKeepsReportsWhenEarlierBugLeavesScope(t *testing.T) {
	first := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids := []int{2, 3}
		if first {
			ids, first = []int{1, 2, 3}, false
		}
		q := r.URL.Query()
		if q.Has("v1") {
			after, _ := strconv.Atoi(q.Get("v1"))
			for len(ids) > 0 && ids[0] <= after {
				ids = ids[1:]
			}
		} else {
			offset, _ := strconv.Atoi(q.Get("offset"))
			ids = ids[min(offset, len(ids)):]
		}
		bugs := []Bug{}
		for _, id := range ids[:min(2, len(ids))] {
			bugs = append(bugs, testBug(id, "sys-libs/zlib: issue"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"bugs": bugs})
	}))
	defer server.Close()
	bugs, err := fetchBugs(t.Context(), server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(bugs) != 3 || bugs[2].ID != 3 {
		t.Fatalf("silently skipped a report after scope change: %+v", bugs)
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
	doc, err := sbom.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	findings, unresolved := testSnapshot(testBug(123, "dev-libs/libsigc++: issue")).Match(doc.Ebuilds)
	if len(findings) != 1 || len(unresolved) != 0 || findings[0].Package.PURL != purl {
		t.Fatalf("lost encoded package identity: findings=%+v unresolved=%+v", findings, unresolved)
	}
}

func TestFetchRetriesAndHonoursCancellation(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"bugs":[]}`))
	}))
	defer server.Close()
	retry := retryablehttp.NewClient()
	retry.Logger, retry.RetryWaitMin, retry.RetryWaitMax = nil, time.Millisecond, time.Millisecond
	client := &Client{BaseURL: server.URL, httpClient: retry.StandardClient()}
	if _, err := client.Fetch(t.Context()); err != nil || requests.Load() != 2 {
		t.Fatalf("retry: requests=%d error=%v", requests.Load(), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Fetch(ctx); err == nil {
		t.Fatal("canceled fetch succeeded")
	}
}

func TestSnapshotRoundTripAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	snapshot := testSnapshot(testBug(123, "sys-fs/fuse: issue"))
	snapshot.Bugs[0].Comments = []Comment{{ID: 1, Created: snapshot.Bugs[0].Created}}
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, digest, err := Load(path)
	if err != nil || len(digest) != 64 || len(loaded.Bugs) != 1 || len(loaded.Bugs[0].Comments) != 1 {
		t.Fatalf("load: %+v %q %v", loaded, digest, err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Complete = false
	if err := snapshot.Save(path); err == nil {
		t.Fatal("saved incomplete snapshot")
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != string(original) {
		t.Fatal("failed save changed the existing snapshot")
	}
	for _, mutate := range []func(*Snapshot){
		func(s *Snapshot) { s.SchemaVersion++ },
		func(s *Snapshot) { s.Bugs = append(s.Bugs, s.Bugs[0]) },
		func(s *Snapshot) { s.Bugs[0].Product = "Other" },
		func(s *Snapshot) { s.Bugs[0].Status = "" },
		func(s *Snapshot) { s.Completed = s.Started.Add(-time.Hour) },
	} {
		s := testSnapshot(testBug(123, "sys-fs/fuse: issue"))
		mutate(&s)
		if err := s.Validate(); err == nil {
			t.Fatalf("accepted invalid snapshot: %+v", s)
		}
	}
}

func TestMatchAssociatesPackagesWithoutGuessingVersionRanges(t *testing.T) {
	pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl", Version: "99", PURL: "pkg:ebuild/dev-libs/openssl@99"}
	snapshot := testSnapshot(
		testBug(123, "<dev-libs/openssl-{3.5.10,4.1.1}: vulnerabilities", "CVE-2026-1234", "CVE-2026-5678"),
		testBug(124, "dev-libs/openssl: security report"),
		testBug(125, "dev-libs/openssl and dev-libs/other: issue", "CVE-2026-9999"),
		testBug(126, "unrecognised report"),
		testBug(127, "dev-libs/openssl-other: issue"),
		testBug(128, "<media-libs/gst-plugins-{bad,base}-1.26.11: issue"),
		testBug(129, "<mail-client/thunderbird-{bin,}-140: issue"),
	)
	findings, unresolved := snapshot.Match([]sbom.Package{pkg})
	if len(findings) != 3 || len(unresolved) != 4 {
		t.Fatalf("findings=%+v unresolved=%+v", findings, unresolved)
	}

	for _, finding := range findings {
		if finding.Status != vuln.StatusUnderInvestigation || !finding.Candidate || finding.Package != pkg || !strings.Contains(finding.Note, "https://bugs.gentoo.org/") {
			t.Errorf("unexpected finding: %+v", finding)
		}
	}
	if findings[2].CVE != "GENTOO-BUG-124" {
		t.Fatalf("missing namespaced fallback: %+v", findings)
	}
}

func TestSummaryPackagePreservesNumericNameComponents(t *testing.T) {
	for summary, want := range map[string]string{
		"media-fonts/font-bh-100dpi: vulnerability":                     "media-fonts/font-bh-100dpi",
		"<media-fonts/font-bh-100dpi-1.0-r2: issue":                     "media-fonts/font-bh-100dpi",
		"<dev-libs/openssl-{3.5.10,4.1.1}: issue":                       "dev-libs/openssl",
		"sys-libs/zlib: out-of-bounds read/write":                       "sys-libs/zlib",
		"sys-libs/zlib: use-after-free/double-free":                     "sys-libs/zlib",
		"sys-libs/zlib: CVE-2026-1234/CVE-2026-5678":                    "sys-libs/zlib",
		"sys-libs/zlib: issue affects sys-libs/zlib":                    "sys-libs/zlib",
		"sys-libs/zlib: use-after-free and double-free":                 "sys-libs/zlib",
		"net-misc/curl: internet-facing/remote crash":                   "net-misc/curl",
		"sys-libs/zlib: affects sys-libs/zlib and sys-libs/zlib":        "sys-libs/zlib",
		"sys-libs/zlib: affects (sys-libs/zlib) and sys-libs/zlib":      "sys-libs/zlib",
		"sys-libs/zlib: affects sys-libs/zlib >= 1.2 and sys-libs/zlib": "sys-libs/zlib",
		"sys-libs/zlib: affects sys-libs/zlib >=1.2+sys-libs/zlib":      "sys-libs/zlib",
		"sys-libs/zlib: affects sys-libs/zlib | sys-libs/zlib":          "sys-libs/zlib",
		"sys-libs/zlib: affects sys-libs/zlib >=1.2|sys-libs/zlib":      "sys-libs/zlib",
		"sys-libs/zlib: affects sys-libs/zlib (>=1.2), sys-libs/zlib":   "sys-libs/zlib",
		"sys-libs/zlib: affects sys-libs/zlib (>= 1.2), sys-libs/zlib":  "sys-libs/zlib",
		"sys-libs/zlib: affects sys-libs/zlib causes a crash":           "sys-libs/zlib",
		"dev-libs/openssl and dev-libs/openssl: issue":                  "dev-libs/openssl",
		"dev-libs/openssl: affects openssl and openssl":                 "dev-libs/openssl",
		"dev-libs/openssl: affects openssl and dev-libs/openssl":        "dev-libs/openssl",
		"dev-libs/openssl: affects openssl-1.2 and openssl":             "dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL and OpenSSL":                 "dev-libs/openssl",
		"sys-libs/zlib: affects zlib-{1.2,1.3} and zlib":                "sys-libs/zlib",
		"sys-libs/zlib: affects zlib >=1.2 and sys-libs/zlib":           "sys-libs/zlib",
		"sys-libs/zlib: zlibCompress and zlibDecompress overflow":       "sys-libs/zlib",
		"dev-libs/openssl: affects OpenSSL 1.2 and 1.3":                 "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1.2, 1.3 and dev-libs/openssl":       "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1.2 and 1.3 and dev-libs/openssl":    "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1.2,1.3 and dev-libs/openssl":        "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL and OpenSSL.":                        "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL-1.2. issue":                          "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL.so and OpenSSL.fn fail":              "dev-libs/openssl",
		"dev-libs/openssl: openssl/openssl issue":                       "dev-libs/openssl",
		"dev-libs/openssl dev-libs/openssl: issue":                      "dev-libs/openssl",
		"dev-libs/openssl >= 3.5.9-r1: issue":                           "dev-libs/openssl",
		"sys-libs/zlib-1.2: issue affects sys-libs/zlib-1.3":            "sys-libs/zlib",
		"sys-libs/zlib: issue affects sys-libs/zlib.":                   "sys-libs/zlib",
		"dev-libs/openssl < 3.5.9 and dev-libs/openssl: issue":          "dev-libs/openssl",
		"dev-libs/openssl and dev-libs/openssl-{3.4.8,3.5.9}: issue":    "dev-libs/openssl",
		"dev-libs/openssl &dev-libs/openssl-{3.4.8,3.5.9}: issue":       "dev-libs/openssl",
		"dev-libs/openssl AND dev-libs/openssl: issue":                  "dev-libs/openssl",
		"dev-libs/openssl (and dev-libs/openssl): issue":                "dev-libs/openssl",
		"dev-libs/openssl < 3.5.9, dev-libs/openssl: issue":             "dev-libs/openssl",
		"dev-libs/openssl <3.5.9/dev-libs/openssl: issue":               "dev-libs/openssl",
		"dev-libs/openssl <3.5.9&dev-libs/openssl: issue":               "dev-libs/openssl",
		"dev-libs/openssl <3.5.9+dev-libs/openssl: issue":               "dev-libs/openssl",
		"dev-libs/libsigc++: issue":                                     "dev-libs/libsigc++",
		"dev-libs/libsigc++: affects libsigc++ and libsigc++":           "dev-libs/libsigc++",
		"dev-libs/libsigc++: libsigc++ (dev-libs/libsigc++) issue":      "dev-libs/libsigc++",
		"sys-libs/zlib: https://example.org/advisory/sys-libs/other":    "sys-libs/zlib",
		"sys-libs/zlib: HTTPS://example.org/dev-libs/openssl":           "sys-libs/zlib",
		"<dev-libs/openssl-3.5.9, <dev-libs/openssl-3.4.1: issue":       "dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL,OpenSSL,OpenSSL":             "dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL 1.2,1.3,1.4":                 "dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL 1.2.":                        "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1.2,1.3,1.4 and dev-libs/openssl":    "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL,OpenSSL,dev-libs/openssl":            "dev-libs/openssl",
		"dev-libs/openssl,dev-libs/openssl,dev-libs/openssl: issue":     "dev-libs/openssl",
		"dev-libs/openssl and dev-libs/openssl,dev-libs/openssl: issue": "dev-libs/openssl",
		"sys-libs/zlib: see (https://example.org/dev-libs/openssl)":     "sys-libs/zlib",
		"dev-libs/openssl:0/3: issue":                                   "dev-libs/openssl",
		"dev-libs/openssl: affects dev-libs/openssl:0/3 and openssl":    "dev-libs/openssl",
		"dev-libs/openssl: affects openssl:stable and openssl":          "dev-libs/openssl",
		"sys-libs/zlib: Zlib::GzipReader issue":                         "sys-libs/zlib",
		"app-emulation/qemu-2.7.0-r5: 9pfs: memory leakage":             "app-emulation/qemu",
		"dev-libs/openssl:= and openssl: vulnerabilities":               "dev-libs/openssl",
		"dev-libs/openssl:* and openssl: vulnerabilities":               "dev-libs/openssl",
		"sys-libs/zlib: affects [sys-libs/zlib] and [zlib]":             "sys-libs/zlib",
		"sys-libs/zlib: affects `zlib` and 'zlib'":                      "sys-libs/zlib",
		"dev-libs/openssl: affects OpenSSL and <dev-libs/openssl-3.5.9": "dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL and <OpenSSL-3.5.9":          "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL version check bypass":                "dev-libs/openssl",
		"dev-libs/openssl:0 dev-libs/openssl:0/3: issue":                "dev-libs/openssl",
		"<dev-libs/openssl-3.5.9:0/3: issue":                            "dev-libs/openssl",
		"sys-libs/zlib: see `https://example.org/dev-libs/openssl`":     "sys-libs/zlib",
		"dev-libs/openssl: OpenSSL up to date":                          "dev-libs/openssl",
		"dev-libs/openssl: also affects OpenSSL":                        "dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL as well as OpenSSL":          "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1.2 as well as dev-libs/openssl":     "dev-libs/openssl",
		"dev-libs/openssl as well as dev-libs/openssl: issue":           "dev-libs/openssl",
		"dev-libs/openssl AS WELL AS openssl-1.2: issue":                "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1 as well as 2 and dev-libs/openssl": "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL; OpenSSL":                            "dev-libs/openssl",
		"dev-libs/openssl;openssl: issue":                               "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1.2;1.3 and dev-libs/openssl":        "dev-libs/openssl",
		"dev-libs/openssl: also affects: OpenSSL":                       "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL's and OpenSSL's parsers":             "dev-libs/openssl",
		"dev-libs/openssl: \u201cOpenSSL\u201d and \u201cOpenSSL\u201d": "dev-libs/openssl",
		"dev-libs/openssl along with openssl: issue":                    "dev-libs/openssl",
		"dev-libs/openssl: OpenSSL along with OpenSSL":                  "dev-libs/openssl",
		"dev-libs/openssl: also affects:OpenSSL":                        "dev-libs/openssl",
		"sys-libs/zlib:\u00a0affects\u00a0zlib":                         "sys-libs/zlib",
		"sys-libs/zlib: see \u201chttps://example.org/advisory\u201d":   "sys-libs/zlib",
		"dev-libs/openssl: OpenSSL alongside OpenSSL":                   "dev-libs/openssl",
		"dev-libs/openssl plus openssl: issue":                          "dev-libs/openssl",
		"<games-fps/prboom-plus-2.5.1.7.82: issue":                      "games-fps/prboom-plus",
		"net-analyzer/tcpdump: TCPDump {ISIS|RSVP} decoding issue":      "net-analyzer/tcpdump",
	} {
		got, ok := summaryPackage(summary)
		if !ok || got != want {
			t.Errorf("%q: got %q/%v, want %q", summary, got, ok, want)
		}
	}
}

func TestSummaryPackageRejectsMultiplePackages(t *testing.T) {
	for _, summary := range []string{
		"sys-libs/zlib and dev-libs/other: issue",
		"<dev-db/mysql-8.0.x: vulnerabilities",
		"sys-libs/zlib: also affects virtual/libc",
		"sys-libs/zlib: affects sys-libs/zlib and zlib-ng",
		"sys-libs/zlib: affects (sys-libs/zlib) and zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib >= 1.2 and zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib >=1.2+zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib | zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib >=1.2|zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib (>=1.2), zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib (>= 1.2), zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib/zlib-ng",
		"sys-libs/zlib: affects sys-libs/zlib, zlib-ng",
		"<dev-libs/openssl-3.5.9+libressl: vulnerabilities",
		"<dev-libs/openssl-3.5.9&libressl: vulnerabilities",
		"sys-libs/zlib and dev-libs/{openssl,libressl}: vulnerabilities",
		"read/write overflow in sys-libs/zlib",
		"dev-libs/openssl and libressl: vulnerabilities",
		"dev-libs/openssl: affects openssl and libressl",
		"dev-libs/openssl: affects openssl-1.2 and libressl",
		"dev-libs/openssl: affects openssl-{1.2,1.3} and libressl",
		"dev-libs/openssl: affects OpenSSL and LibreSSL",
		"dev-libs/openssl: affects OpenSSL 1.2 and 1.3 and LibreSSL",
		"dev-libs/openssl: affects openssl 1.2 and 1.3, libressl",
		"dev-libs/openssl: affects openssl+libressl",
		"dev-libs/openssl: affects openssl-1.2+libressl",
		"dev-libs/openssl: affects LibreSSL 1.2, 1.3 and dev-libs/openssl-3.5.9",
		"dev-libs/openssl: LibreSSL 1.2 and 1.3 and dev-libs/openssl",
		"dev-libs/openssl: LibreSSL 1.2,1.3 and dev-libs/openssl",
		"dev-libs/openssl: affects LibreSSL and OpenSSL.",
		"dev-libs/openssl: affects libressl/openssl",
		"sys-libs/zlib: affects zlib{,-ng}",
		"sys-libs/zlib: affects zlib{, -ng}",
		"sys-libs/zlib: affects zlib-{ng,compat}",
		"dev-libs/openssl: affects libressl and openssl",
		"sys-libs/zlib: affects zlib-ng and sys-libs/zlib",
		"sys-libs/zlib: affects zlib-ng >=1.2 and sys-libs/zlib",
		"dev-libs/openssl libressl: vulnerabilities",
		"dev-libs/openssl <3.5.9|libressl: vulnerabilities",
		"dev-libs/openssl or libressl: vulnerabilities",
		"dev-libs/openssl & libressl: vulnerabilities",
		"dev-libs/openssl < 3.5.9 and libressl: vulnerabilities",
		"dev-libs/openssl and/or libressl: vulnerabilities",
		"dev-libs/openssl + libressl: vulnerabilities",
		"dev-libs/openssl &libressl: vulnerabilities",
		"dev-libs/openssl < 3.5.9, libressl: vulnerabilities",
		"dev-libs/openssl <3.5.9/libressl: vulnerabilities",
		"dev-libs/openssl <3.5.9&libressl: vulnerabilities",
		"dev-libs/openssl <3.5.9+libressl: vulnerabilities",
		"sys-libs/zlib: issue affects sys-libs/zlib{, -ng}",
		"dev-libs/openssl AND libressl: vulnerabilities",
		"dev-libs/openssl (and libressl): vulnerabilities",
		"<dev-libs/openssl- {3.4.8,3.5.9}: vulnerabilities",
		"<dev-libs/openssl- 3.4.8: vulnerability",
		"dev-libs/openssl- 3.5.9-r1: vulnerability",
		"<media-libs/gst-plugins-{bad,base}-1.26.11: issue",
		"sys-libs/zlib: see (https://example.org/advisory),dev-libs/openssl",
		"sys-libs/zlib: see [https://example.org/advisory],dev-libs/openssl",
		"dev-libs/openssl:0 and libressl: vulnerabilities",
		"dev-libs/openssl: affects dev-libs/openssl:0 and libressl",
		"dev-libs/openssl: affects openssl:stable and libressl",
		"sys-libs/zlib: affects zlib-{ng,compat}-1.2",
		"<dev-libs/openssl-3.5.9, <dev-libs/libressl-3.4.1: issue",
		"<dev-libs/openssl, <dev-libs/openssl: issue",
		"dev-libs/openssl: affects openssl 3.x and libressl",
		"dev-libs/openssl: affects openssl >=3.* and libressl",
		"dev-libs/openssl: affects OpenSSL,OpenSSL,LibreSSL",
		"dev-libs/openssl: LibreSSL,OpenSSL,dev-libs/openssl",
		"dev-libs/openssl: OpenSSL 1.2,1.3,LibreSSL",
		"dev-libs/openssl and dev-libs/openssl,: issue",
		"dev-libs/openssl:= and libressl: vulnerabilities",
		"dev-libs/openssl:* and libressl: vulnerabilities",
		"sys-libs/zlib: affects [sys-libs/zlib] and zlib-ng",
		"sys-libs/zlib: affects `zlib` and zlib-ng",
		"sys-libs/zlib: affects \"zlib\" and zlib-ng",
		"sys-libs/zlib: affects zlib-ng and 'zlib'",
		"dev-libs/openssl: affects openssl-3.* and libressl",
		"dev-libs/openssl: affects dev-libs/openssl-3.* and libressl",
		"dev-libs/openssl: affects OpenSSL versions 1.2 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL v1.2 and LibreSSL",
		"dev-libs/openssl: affects LibreSSL and <dev-libs/openssl-3.5.9",
		"dev-libs/openssl: affects LibreSSL and <OpenSSL-3.5.9",
		"sys-libs/zlib: see `https://example.org/advisory`,dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL versions >= 3.5.9 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL version < 1.2 and LibreSSL",
		"dev-libs/openssl:0 libressl: vulnerabilities",
		"dev-libs/openssl:0/3 libressl: vulnerabilities",
		"dev-libs/openssl:= libressl: vulnerabilities",
		"<dev-libs/openssl:0: issue",
		"dev-libs/openssl: affects openssl- 1.2 and libressl",
		"dev-libs/openssl: affects OpenSSL- {1.2,1.3} and LibreSSL",
		"dev-libs/openssl: affects OpenSSL-v1.2 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL >=v3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL versions >=v3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL up to 3.5 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL >= versions 1.2 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL before 3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL {1.2,1.3} and LibreSSL",
		"dev-libs/openssl: affects OpenSSL versions: 1.2 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL versions up to 3.5 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL 1.2 - 1.3 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL 1.2 to 1.3 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL 1.2 through 1.3 and LibreSSL",
		"dev-libs/openssl: also affects libressl",
		"dev-libs/openssl: affects OpenSSL as well as LibreSSL",
		"dev-libs/openssl: LibreSSL as well as OpenSSL",
		"dev-libs/openssl: affects OpenSSL before version 3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL 1.2 -1.3 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL 1.2 \u20131.3 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL 1.2 \u20141.3 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL >= v 3.0 and LibreSSL",
		"dev-libs/openssl: affects LibreSSL",
		"dev-libs/openssl as well as dev-libs/libressl: issue",
		"dev-libs/openssl as well as: issue",
		"dev-libs/openssl: LibreSSL 1.2 as well as 1.3 and dev-libs/openssl",
		"dev-libs/openssl: affects openssl; LibreSSL",
		"dev-libs/openssl: LibreSSL; OpenSSL",
		"dev-libs/openssl;libressl: issue",
		"dev-libs/openssl: OpenSSL 1.2; LibreSSL",
		"dev-libs/openssl: LibreSSL 1.2;1.3 and dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL versions:1.2 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL versions v 3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL -{1.2,1.3} and LibreSSL",
		"dev-libs/openssl: affects OpenSSL (all versions) and LibreSSL",
		"dev-libs/openssl: also affects: LibreSSL",
		"dev-libs/openssl: OpenSSL's and LibreSSL's parsers",
		"dev-libs/openssl: \u201cOpenSSL\u201d and \u201cLibreSSL\u201d",
		"dev-libs/openssl: OpenSSL\u2019s and LibreSSL\u2019s parsers",
		"dev-db/mysql-8.0.x: vulnerability",
		"dev-libs/openssl: OpenSSL along with LibreSSL",
		"dev-libs/openssl: LibreSSL along with OpenSSL",
		"dev-libs/openssl along with libressl: issue",
		"dev-libs/openssl: OpenSSL versions before 3.0 and LibreSSL",
		"dev-libs/openssl: OpenSSL versions to 3.0 and LibreSSL",
		"dev-libs/openssl: OpenSSL version through 3.0 and LibreSSL",
		"dev-libs/openssl: OpenSSL prior to 3.0 and LibreSSL",
		"dev-libs/openssl: OpenSSL earlier than 3.0 and LibreSSL",
		"dev-libs/openssl: also affects:libressl",
		"dev-libs/openssl: LibreSSL and\u00a0OpenSSL",
		"dev-libs/openssl: https://example.org/\u00a0dev-libs/libressl",
		"sys-libs/zlib: see \u201chttps://example.org/advisory\u201d,dev-libs/openssl",
		"dev-libs/openssl: affects OpenSSL 1.2 onwards and LibreSSL",
		"dev-libs/openssl: affects OpenSSL older than 3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL * and LibreSSL",
		"dev-libs/openssl: affects OpenSSL >= * and LibreSSL",
		"dev-libs/openssl: affects [OpenSSL]:0/3 and LibreSSL",
		"dev-libs/openssl: affects `OpenSSL`:0/3 and LibreSSL",
		"dev-libs/openssl: affects (OpenSSL):= and LibreSSL",
		"dev-libs/openssl: affects OpenSSL alongside LibreSSL",
		"dev-libs/openssl: affects OpenSSL plus LibreSSL",
		"dev-libs/openssl: LibreSSL alongside OpenSSL",
		"dev-libs/openssl: LibreSSL plus OpenSSL",
		"dev-libs/openssl: affects OpenSSL from 1.2 to 1.3 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL between 1.2 and 1.3 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL below 3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL versions below 3.0 and LibreSSL",
		"dev-libs/openssl: affects OpenSSL {<1.2,>=1.3} and LibreSSL",
		"dev-libs/openssl: affects OpenSSL >=* and LibreSSL",
		"dev-libs/openssl: affects OpenSSL <{1.2,1.3} and LibreSSL",
		"dev-libs/openssl: affects OpenSSL (stable) and LibreSSL",
		"dev-libs/openssl: affects OpenSSL (CVE-2026-1234) and LibreSSL",
	} {
		if name, ok := summaryPackage(summary); ok {
			t.Errorf("accepted ambiguous summary %q as %q", summary, name)
		}
	}
}

func TestMatchReconcilesSamePackageDuplicateAliases(t *testing.T) {
	pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl", Version: "1", PURL: "pkg:ebuild/dev-libs/openssl@1"}
	canonical := testBug(123, "dev-libs/openssl: issue", "CVE-2026-1234")
	duplicate := testBug(124, "dev-libs/openssl: duplicate")
	duplicate.DuplicateOf = &canonical.ID
	chain := testBug(125, "dev-libs/openssl: duplicate chain")
	chain.DuplicateOf = &duplicate.ID
	unique := testBug(126, "dev-libs/openssl: another alias", "CVE-2026-5678")
	unique.DuplicateOf = &canonical.ID
	findings, unresolved := testSnapshot(canonical, duplicate, chain, unique).Match([]sbom.Package{pkg})
	if len(findings) != 4 || len(unresolved) != 0 {
		t.Fatalf("findings=%+v unresolved=%+v", findings, unresolved)
	}
	for _, finding := range findings {
		want := "CVE-2026-1234"
		if finding.RefID == "126" {
			want = "CVE-2026-5678"
		}
		if finding.CVE != want {
			t.Errorf("report %s: identity=%s, want %s", finding.RefID, finding.CVE, want)
		}
	}
	findings = append(findings,
		vuln.Finding{CVE: "CVE-2026-1234", Package: pkg, Source: vuln.SourceGLSA, Status: vuln.StatusFixed},
		vuln.Finding{CVE: "CVE-2026-5678", Package: pkg, Source: vuln.SourceGLSA, Status: vuln.StatusFixed},
	)
	resolved := vuln.Resolve(findings)
	if len(resolved) != 2 {
		t.Fatalf("duplicates left extra uncertainty: %+v", resolved)
	}
	var references []string
	for _, finding := range resolved {
		if finding.Status != vuln.StatusFixed {
			t.Errorf("duplicate weakened evaluated verdict: %+v", finding)
		}
		for _, reference := range finding.References {
			references = append(references, reference.RefID)
		}
	}
	slices.Sort(references)
	if strings.Join(references, ",") != "123,124,125,126" {
		t.Errorf("lost supporting reports: %v", references)
	}
}

func BenchmarkMatchDuplicateChain(b *testing.B) {
	for _, count := range []int{16, 128} {
		for _, installed := range []bool{false, true} {
			b.Run(fmt.Sprintf("%d/installed=%t", count, installed), func(b *testing.B) {
				bugs := make([]Bug, count)
				for index := range bugs {
					bugs[index] = testBug(index+1, "dev-libs/openssl: duplicate")
					if index > 0 {
						bugs[index].DuplicateOf = &bugs[index-1].ID
					}
				}
				snapshot := testSnapshot(bugs...)
				var packages []sbom.Package
				if installed {
					packages = []sbom.Package{{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl"}}
				}
				for b.Loop() {
					snapshot.Match(packages)
				}
			})
		}
	}
}

func TestMatchDoesNotInferDuplicateIdentityAcrossUnresolvedScope(t *testing.T) {
	for _, targetSummary := range []string{"sys-libs/zlib: issue", "dev-libs/openssl and libressl: issue", "unknown report"} {
		t.Run(targetSummary, func(t *testing.T) {
			canonical := testBug(123, targetSummary, "CVE-2026-1234")
			duplicate := testBug(124, "dev-libs/openssl: duplicate")
			duplicate.DuplicateOf = &canonical.ID
			pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl"}
			findings, _ := testSnapshot(canonical, duplicate).Match([]sbom.Package{pkg})
			if len(findings) != 1 || findings[0].CVE != "GENTOO-BUG-124" {
				t.Fatalf("inferred identity across package scope: %+v", findings)
			}
		})
	}
}

func TestMatchKeepsMissingAndCyclicDuplicateTargetsUncertain(t *testing.T) {
	for _, targetID := range []int{124, 999} {
		duplicate := testBug(124, "dev-libs/openssl: duplicate")
		duplicate.DuplicateOf = &targetID
		pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl"}
		findings, unresolved := testSnapshot(duplicate).Match([]sbom.Package{pkg})
		if len(findings) != 1 || findings[0].CVE != "GENTOO-BUG-124" || len(unresolved) != 0 {
			t.Fatalf("target %d: findings=%+v unresolved=%+v", targetID, findings, unresolved)
		}
	}
}

func TestLoadRejectsMissingEvidenceFields(t *testing.T) {
	bug := testBug(123, "sys-libs/zlib: issue")
	bug.Comments = []Comment{{ID: 1, Created: bug.Created}}
	data, err := json.Marshal(testSnapshot(bug))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"alias", "text", "count", "is_private"} {
		for _, omit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/omit=%v", field, omit), func(t *testing.T) {
				var raw map[string]any
				if err := json.Unmarshal(data, &raw); err != nil {
					t.Fatal(err)
				}
				fields := raw["bugs"].([]any)[0].(map[string]any)
				if field != "alias" {
					fields = fields["comments"].([]any)[0].(map[string]any)
				}
				fields[field] = nil
				if omit {
					delete(fields, field)
				}
				invalid, err := json.Marshal(raw)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "snapshot.json")
				if err := os.WriteFile(path, invalid, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, _, err := Load(path); err == nil {
					t.Fatal("accepted incomplete evidence")
				}
			})
		}
	}
}

func TestLoadRejectsMissingReportState(t *testing.T) {
	bug := testBug(123, "sys-libs/zlib: issue")
	bug.Status = "CONFIRMED"
	encoded, err := json.Marshal(testSnapshot(bug))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"status", "resolution", "see_also", "url", "dupe_of"} {
		t.Run(field, func(t *testing.T) {
			var raw map[string]any
			if err := json.Unmarshal(encoded, &raw); err != nil {
				t.Fatal(err)
			}
			delete(raw["bugs"].([]any)[0].(map[string]any), field)
			invalid, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "snapshot.json")
			if err := os.WriteFile(path, invalid, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Load(path); err == nil {
				t.Fatal("accepted missing report state/link field")
			}
		})
	}
}

func TestBugAllowsEmptyReportStateFields(t *testing.T) {
	for _, raw := range []string{
		`{"id":123,"alias":[],"status":"CONFIRMED","resolution":null,"see_also":null,"url":null,"dupe_of":null}`,
		`{"id":123,"alias":[],"status":"CONFIRMED","resolution":"","see_also":[],"url":"","dupe_of":null}`,
	} {
		var bug Bug
		if err := json.Unmarshal([]byte(raw), &bug); err != nil {
			t.Fatalf("rejected explicit empty/null state fields: %v", err)
		}
	}
}

func TestSnapshotCreatesParentAndPreservesPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "snapshot.json")
	snapshot := testSnapshot(testBug(123, "sys-libs/zlib: issue"))
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("replacement permissions = %o", info.Mode().Perm())
	}
}

func TestSnapshotSizeLimitPreservesPreviousFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	snapshot := testSnapshot(testBug(123, "sys-libs/zlib: issue"))
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(encoded) + 1) // Encoder adds a newline.
	if err := snapshot.save(path, size); err != nil {
		t.Fatalf("rejected snapshot at size limit: %v", err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.save(path, size-1); err == nil {
		t.Fatal("published oversized snapshot")
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != string(original) {
		t.Fatal("oversized save changed the existing snapshot")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary snapshot left behind: %v / %v", entries, err)
	}
}
