package osv

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// cacheEntry stores derived OSV results, not raw API responses. Bump the
// format version if the fields used for matching change.
type cacheEntry struct {
	Version int
	Key     string
	Fetched time.Time
	Result  json.RawMessage
}

type cachedVulnerability struct {
	Record  Vulnerability
	Missing bool
}

func (c *Client) cacheKey(kind string, query any) string {
	encoded, _ := json.Marshal(query)
	return strings.TrimSuffix(cmp.Or(c.BaseURL, DefaultBaseURL), "/") + "\n" + kind + "\n" + string(encoded)
}

func (c *Client) cachePath(key string) string {
	return filepath.Join(c.CacheDir, fmt.Sprintf("%x.json", sha256.Sum256([]byte(key))))
}

func loadCached[T any](c *Client, key string) (T, bool, error) {
	var zero T
	if c.CacheDir == "" || c.CacheMaxAge <= 0 {
		return zero, false, nil
	}
	path := c.cachePath(key)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, fmt.Errorf("osv: reading cache %s: %w", path, err)
	}
	var entry cacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return zero, false, fmt.Errorf("osv: decoding cache %s (use --osv-cache-max-age=0 to replace): %w", path, err)
	}
	if entry.Version != 1 || entry.Key != key || entry.Fetched.IsZero() || len(entry.Result) == 0 || string(entry.Result) == "null" {
		return zero, false, fmt.Errorf("osv: incompatible cache %s (use --osv-cache-max-age=0 to replace)", path)
	}
	age := time.Since(entry.Fetched)
	if age < 0 || age >= c.CacheMaxAge {
		return zero, false, nil
	}
	var result T
	if err := json.Unmarshal(entry.Result, &result); err != nil {
		return zero, false, fmt.Errorf("osv: decoding cached result %s (use --osv-cache-max-age=0 to replace): %w", path, err)
	}
	return result, true, nil
}

func saveCached[T any](c *Client, key string, result T) error {
	if c.CacheDir == "" {
		return nil
	}
	if err := os.MkdirAll(c.CacheDir, 0o755); err != nil {
		return fmt.Errorf("osv: creating cache directory: %w", err)
	}
	file, err := os.CreateTemp(c.CacheDir, ".osv-*.json")
	if err != nil {
		return fmt.Errorf("osv: creating cache entry: %w", err)
	}
	defer func() { _ = os.Remove(file.Name()) }()
	defer func() { _ = file.Close() }()
	encoded, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("osv: encoding cache result: %w", err)
	}
	if err := json.NewEncoder(file).Encode(cacheEntry{Version: 1, Key: key, Fetched: time.Now().UTC(), Result: encoded}); err != nil {
		return fmt.Errorf("osv: encoding cache entry: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("osv: closing cache entry: %w", err)
	}
	if err := os.Rename(file.Name(), c.cachePath(key)); err != nil {
		return fmt.Errorf("osv: replacing cache entry: %w", err)
	}
	return nil
}
