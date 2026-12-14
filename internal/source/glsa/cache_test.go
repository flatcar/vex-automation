package glsa

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyncCacheReuseAndRefresh(t *testing.T) {
	upstream := newTestUpstream(t)
	dest := filepath.Join(t.TempDir(), "mirror")
	first, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	addUpstreamFile(t, upstream, "glsa-202601-02.xml")
	cached, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, time.Hour)
	if err != nil || !cached.Reused || cached.NewCommit != first.NewCommit || cached.FileCount != 1 {
		t.Fatalf("cached sync = %+v, %v", cached, err)
	}
	refreshed, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, 0)
	if err != nil || refreshed.Reused || refreshed.NewCommit == first.NewCommit || refreshed.FileCount != 2 {
		t.Fatalf("forced sync = %+v, %v", refreshed, err)
	}
	if err := os.Rename(upstream, upstream+"-offline"); err != nil {
		t.Fatal(err)
	}
	if result, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, time.Hour); err != nil || !result.Reused {
		t.Fatalf("offline reuse = %+v, %v", result, err)
	}
	if _, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, 0); err == nil {
		t.Fatal("failed refresh must not fall back to the mirror")
	}
}

func TestSyncCacheInvalidation(t *testing.T) {
	for _, mode := range []string{"expired", "future", "dirty", "ignored", "head", "repo", "schema", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			upstream := newTestUpstream(t)
			if mode == "ignored" {
				if err := os.WriteFile(filepath.Join(upstream, ".gitignore"), []byte("glsa-stray.xml\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				commitAll(t, upstream, "ignore stray advisory")
			}
			dest := filepath.Join(t.TempDir(), "mirror")
			if _, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, time.Hour); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(syncCachePath(dest))
			if err != nil {
				t.Fatal(err)
			}
			var entry syncCache
			if err := json.Unmarshal(data, &entry); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "expired":
				entry.Fetched = time.Now().Add(-2 * time.Hour)
			case "future":
				entry.Fetched = time.Now().Add(time.Hour)
			case "dirty", "ignored":
				if err := os.WriteFile(filepath.Join(dest, "glsa-stray.xml"), []byte("<glsa/>"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "head":
				commitAll(t, dest, "local commit")
			case "repo":
				upstream = newTestUpstream(t)
				addUpstreamFile(t, upstream, "glsa-202601-03.xml")
			case "schema":
				entry.Version++
			}
			data, err = json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "corrupt" {
				data = []byte("{")
			}
			if err := os.WriteFile(syncCachePath(dest), data, 0o600); err != nil {
				t.Fatal(err)
			}
			if mode == "schema" || mode == "corrupt" {
				if _, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, time.Hour); err == nil || !strings.Contains(err.Error(), "--max-age=0") {
					t.Fatalf("expected actionable error, got %v", err)
				}
				if _, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, 0); err != nil {
					t.Fatalf("refresh must repair metadata: %v", err)
				}
				return
			}
			addUpstreamFile(t, upstream, "glsa-202601-02.xml")
			result, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, time.Hour)
			if err != nil || result.Reused || result.FileCount < 2 {
				t.Fatalf("invalidated sync = %+v, %v", result, err)
			}
		})
	}
}
