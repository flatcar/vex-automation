package glsa

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
)

type syncCache struct {
	Version int
	RepoURL string
	Commit  string
	Fetched time.Time
}

func syncCachePath(dest string) string {
	return filepath.Join(dest, ".git", "flatcar-vex-sync.json")
}

// SyncWithMaxAge reuses a clean mirror last synced from repoURL less than
// maxAge ago. Zero always syncs upstream; failures never return cached data.
func SyncWithMaxAge(ctx context.Context, dest, repoURL string, progress io.Writer, maxAge time.Duration) (SyncResult, error) {
	if strings.TrimSpace(dest) == "" {
		return SyncResult{}, fmt.Errorf("glsa sync: dest must not be empty")
	}
	if maxAge < 0 {
		return SyncResult{}, fmt.Errorf("glsa sync: max age must be >= 0")
	}
	if repoURL == "" {
		repoURL = DefaultRepoURL
	}
	if maxAge > 0 {
		result, found, err := reuseMirror(dest, repoURL, maxAge)
		if err != nil {
			return SyncResult{}, err
		}
		if found {
			if err := ctx.Err(); err != nil {
				return SyncResult{}, err
			}
			return result, nil
		}
	}
	result, err := Sync(ctx, dest, repoURL, progress)
	if err != nil {
		return SyncResult{}, err
	}
	entry := syncCache{Version: 1, RepoURL: repoURL, Commit: result.NewCommit, Fetched: time.Now().UTC()}
	data, err := json.Marshal(entry)
	if err != nil {
		return SyncResult{}, fmt.Errorf("glsa sync: encoding cache metadata: %w", err)
	}
	if err := replaceFile(syncCachePath(dest), data); err != nil {
		return SyncResult{}, fmt.Errorf("glsa sync: saving cache metadata: %w", err)
	}
	return result, nil
}

func reuseMirror(dest, repoURL string, maxAge time.Duration) (SyncResult, bool, error) {
	data, err := os.ReadFile(syncCachePath(dest))
	if os.IsNotExist(err) {
		return SyncResult{}, false, nil
	}
	if err != nil {
		return SyncResult{}, false, fmt.Errorf("glsa sync: reading cache metadata: %w", err)
	}
	var entry syncCache
	if err := json.Unmarshal(data, &entry); err != nil {
		return SyncResult{}, false, fmt.Errorf("glsa sync: decoding cache metadata (use --max-age=0 to replace): %w", err)
	}
	if entry.Version != 1 || entry.Fetched.IsZero() || entry.Commit == "" || entry.RepoURL == "" {
		return SyncResult{}, false, fmt.Errorf("glsa sync: incompatible cache metadata (use --max-age=0 to replace)")
	}
	age := time.Since(entry.Fetched)
	if entry.RepoURL != repoURL || age < 0 || age >= maxAge {
		return SyncResult{}, false, nil
	}
	repo, err := git.PlainOpen(dest)
	if err != nil {
		return SyncResult{}, false, fmt.Errorf("glsa sync: opening cached mirror: %w", err)
	}
	commit, err := headCommit(repo)
	if err != nil {
		return SyncResult{}, false, fmt.Errorf("glsa sync: reading cached HEAD: %w", err)
	}
	changes, err := countLocalChanges(repo)
	if err != nil {
		return SyncResult{}, false, fmt.Errorf("glsa sync: checking cached mirror: %w", err)
	}
	if commit != entry.Commit || changes != 0 {
		return SyncResult{}, false, nil
	}
	result, err := (syncer{dest: dest}).summarize(repo, false, commit)
	if err != nil {
		return SyncResult{}, false, err
	}
	// Git status omits ignored files, but LoadDir reads ignored advisories too.
	paths, err := treePaths(repo, plumbing.NewHash(commit))
	if err != nil {
		return SyncResult{}, false, fmt.Errorf("glsa sync: reading cached tree: %w", err)
	}
	tracked := make(map[string]bool, len(paths))
	for _, path := range paths {
		tracked[filepath.Join(dest, filepath.FromSlash(path))] = true
	}
	files, err := FindFiles(dest)
	if err != nil {
		return SyncResult{}, false, err
	}
	for _, file := range files {
		if !tracked[file] {
			return SyncResult{}, false, nil
		}
	}
	result.Reused = true
	return result, true, nil
}
