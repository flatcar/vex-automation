package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCacheReusesQueriesAndAdvisoriesAcrossClients(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, `{"id":"GO-1","aliases":["CVE-1"]}`)
			return
		}
		var request queryBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		response := queryBatchResponse{}
		for _, query := range request.Queries {
			result := queryResult{}
			if query.Package.Name == testPackage.Name {
				result.Vulns = []queryVuln{{ID: "GO-1"}}
			}
			response.Results = append(response.Results, result)
		}
		_ = json.NewEncoder(w).Encode(response)
	})
	client.CacheDir, client.CacheMaxAge = t.TempDir(), time.Hour
	safe := goPackage("example.com/safe", "v2")
	first, err := client.Query(context.Background(), []Package{testPackage, safe})
	if err != nil {
		t.Fatal(err)
	}
	secondClient := &Client{BaseURL: client.BaseURL + "/", CacheDir: client.CacheDir, CacheMaxAge: time.Hour}
	second, err := secondClient.Query(context.Background(), []Package{safe, testPackage, safe})
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("cached Query = %v, %v; want %v", second, err, first)
	}
	records, err := secondClient.Get(context.Background(), []string{"GO-1"})
	if err != nil || records["GO-1"].ID != "GO-1" {
		t.Fatalf("cached Get = %v, %v", records, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("got %d requests, want one batch plus one GET", calls.Load())
	}
	_, err = secondClient.Query(context.Background(), []Package{goPackage(safe.Name, "v3")})
	if err != nil || calls.Load() != 3 {
		t.Fatalf("different package version must query upstream: calls=%d, error=%v", calls.Load(), err)
	}
}

func TestCacheFreshnessAndRefresh(t *testing.T) {
	for _, mode := range []string{"expired", "future", "refresh", "other-server"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			handler := func(w http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				if request.Method == http.MethodGet {
					_, _ = fmt.Fprint(w, `{"id":"GO-1"}`)
					return
				}
				_, _ = fmt.Fprint(w, `{"results":[{}]}`)
			}
			client := newTestClient(t, handler)
			client.CacheDir, client.CacheMaxAge = t.TempDir(), time.Hour
			if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Get(context.Background(), []string{"GO-1"}); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "expired":
				rewriteCache(t, client, func(entry *cacheEntry) { entry.Fetched = time.Now().Add(-2 * time.Hour) })
			case "future":
				rewriteCache(t, client, func(entry *cacheEntry) { entry.Fetched = time.Now().Add(time.Hour) })
			case "refresh":
				client.CacheMaxAge = 0
			case "other-server":
				other := newTestClient(t, handler)
				client.BaseURL = other.BaseURL
			}
			if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Get(context.Background(), []string{"GO-1"}); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 4 {
				t.Fatalf("got %d requests, want 4", calls.Load())
			}
		})
	}
}

func TestCacheErrorsNeverUseStaleResults(t *testing.T) {
	for _, mode := range []string{"network", "schema", "identity", "corrupt", "missing-result", "write"} {
		t.Run(mode, func(t *testing.T) {
			var fail atomic.Bool
			client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				if fail.Load() {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = fmt.Fprint(w, `{"results":[{}]}`)
			})
			client.CacheDir, client.CacheMaxAge = t.TempDir(), time.Hour
			if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
				t.Fatal(err)
			}
			path := client.cachePath(client.cacheKey("query", testPackage))
			switch mode {
			case "network":
				client.CacheMaxAge = 0
				fail.Store(true)
			case "schema":
				rewriteCache(t, client, func(entry *cacheEntry) { entry.Version++ })
			case "identity":
				rewriteCache(t, client, func(entry *cacheEntry) { entry.Key = "other" })
			case "corrupt":
				if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "missing-result":
				rewriteCache(t, client, func(entry *cacheEntry) { entry.Result = nil })
			case "write":
				client.CacheDir = filepath.Join(client.CacheDir, "not-a-directory")
				if err := os.WriteFile(client.CacheDir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				client.CacheMaxAge = 0
			}
			if _, err := client.Query(context.Background(), []Package{testPackage}); err == nil {
				t.Fatal("expected an explicit cache or fetch error")
			}
			if mode != "network" && mode != "write" {
				client.CacheMaxAge = 0
				if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
					t.Fatalf("forced refresh must repair invalid entry: %v", err)
				}
			}
		})
	}
}

func rewriteCache(t *testing.T, client *Client, change func(*cacheEntry)) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(client.CacheDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var entry cacheEntry
		if err := json.Unmarshal(data, &entry); err != nil {
			t.Fatal(err)
		}
		change(&entry)
		data, err = json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCachedAdvisoryRefreshFailure(t *testing.T) {
	var fail atomic.Bool
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, `{"id":"GO-1"}`)
	})
	client.CacheDir, client.CacheMaxAge = t.TempDir(), time.Hour
	if _, err := client.Get(context.Background(), []string{"GO-1"}); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	client.CacheMaxAge = 0
	if _, err := client.Get(context.Background(), []string{"GO-1"}); err == nil || !strings.Contains(err.Error(), "GO-1") {
		t.Fatalf("expected refresh error with advisory ID, got %v", err)
	}
}

func TestCacheReusesMissingAdvisory(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "not found", http.StatusNotFound)
	})
	client.CacheDir, client.CacheMaxAge = t.TempDir(), time.Hour
	for range 2 {
		records, err := client.Get(context.Background(), []string{"MISSING"})
		if err != nil || len(records) != 0 {
			t.Fatalf("missing advisory = %v, %v", records, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("got %d requests, want 1", calls.Load())
	}
}
