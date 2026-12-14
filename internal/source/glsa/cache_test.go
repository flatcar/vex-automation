package glsa

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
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

func TestSyncCacheRelativeRepoIdentityAcrossWorkingDirectories(t *testing.T) {
	firstUpstream := filepath.Join(t.TempDir(), "upstream")
	secondUpstream := filepath.Join(t.TempDir(), "upstream")
	for _, path := range []string{firstUpstream, secondUpstream} {
		if err := os.Rename(newTestUpstream(t), path); err != nil {
			t.Fatal(err)
		}
	}
	addUpstreamFile(t, secondUpstream, "glsa-202601-02.xml")
	dest := filepath.Join(t.TempDir(), "mirror")

	t.Chdir(filepath.Dir(firstUpstream))
	first, err := SyncWithMaxAge(context.Background(), dest, "./"+filepath.Base(firstUpstream), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(secondUpstream))
	second, err := SyncWithMaxAge(context.Background(), dest, "./"+filepath.Base(secondUpstream), nil, time.Hour)
	if err != nil || second.Reused || second.NewCommit == first.NewCommit || second.FileCount != 2 {
		t.Fatalf("different relative upstream must refresh: %+v, %v", second, err)
	}
	reused, err := SyncWithMaxAge(context.Background(), dest, secondUpstream, nil, time.Hour)
	if err != nil || !reused.Reused || reused.NewCommit != second.NewCommit {
		t.Fatalf("equivalent absolute upstream must reuse: %+v, %v", reused, err)
	}
}

func TestSyncCacheSeparateGitDirectory(t *testing.T) {
	for _, maxAge := range []time.Duration{time.Hour, 0} {
		t.Run(maxAge.String(), func(t *testing.T) {
			upstream := newTestUpstream(t)
			root := t.TempDir()
			dest, gitDir := filepath.Join(root, "mirror"), filepath.Join(root, "git-storage")
			command := exec.Command("git", "clone", "--separate-git-dir="+gitDir, upstream, dest)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("separate-git-dir clone: %v\n%s", err, output)
			}
			first, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, maxAge)
			if err != nil {
				t.Fatalf("initial sync: %v", err)
			}
			addUpstreamFile(t, upstream, "glsa-202601-02.xml")
			second, err := SyncWithMaxAge(context.Background(), dest, upstream, nil, maxAge)
			if err != nil {
				t.Fatal(err)
			}
			if maxAge > 0 {
				if !second.Reused || second.NewCommit != first.NewCommit || second.FileCount != 1 {
					t.Fatalf("expected separate-git-dir cache reuse: %+v", second)
				}
			} else if second.Reused || second.NewCommit == first.NewCommit || second.FileCount != 2 {
				t.Fatalf("expected separate-git-dir refresh: %+v", second)
			}
		})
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
			cachePath := filepath.Join(dest, ".git", "flatcar-vex-sync.json")
			data, err := os.ReadFile(cachePath)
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
			if err := os.WriteFile(cachePath, data, 0o600); err != nil {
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
