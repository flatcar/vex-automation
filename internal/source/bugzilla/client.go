package bugzilla

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	pageSize         = 100
	packageBatchSize = 25
	maxRequests      = 100
)

// Client reads public report metadata. Requests are sequential and paced.
type Client struct {
	BaseURL  string
	interval time.Duration
}

// Fetch searches title substrings for the supplied qualified package names.
// Search hits are candidates for local identity checks, not version verdicts.
func (c *Client) Fetch(ctx context.Context, names []string) (Snapshot, error) {
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	snapshot := Snapshot{SchemaVersion: 2, BaseURL: base, Packages: slices.Clone(names),
		Fetched: time.Now().UTC(), Bugs: []Bug{}}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, err
	}
	slices.Sort(snapshot.Packages)
	snapshot.Packages = slices.Compact(snapshot.Packages)
	// Fresh HTTP/1 connections prevent net/http from replaying failed GETs.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	client := &http.Client{
		Timeout: 45 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			DisableKeepAlives: true,
			Protocols:         protocols,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	bugs, err := c.search(ctx, client, base, snapshot.Packages)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.Bugs = bugs
	snapshot.Fetched = time.Now().UTC()
	return snapshot, snapshot.Validate()
}

func (c *Client) search(ctx context.Context, client *http.Client, base string, names []string) ([]Bug, error) {
	interval := c.interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	var nextRequest time.Time
	bugs := []Bug{}
	seen := map[int]bool{}
	requests, remaining := 0, maxSnapshotBytes
	for start := 0; start < len(names); start += packageBatchSize {
		batch := names[start:min(start+packageBatchSize, len(names))]
		lastID := 0
		for {
			if requests >= maxRequests {
				return nil, fmt.Errorf("bugzilla: search exceeded %d requests", maxRequests)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Until(nextRequest)):
			}
			query := url.Values{
				"product": {Product}, "component": {Component}, "summary": batch,
				"short_desc_type": {"anywordssubstr"},
				"limit":           {strconv.Itoa(pageSize)}, "order": {"bug_id"},
				"f1": {"bug_id"}, "o1": {"greaterthan"}, "v1": {strconv.Itoa(lastID)},
				"include_fields": {"id,alias,summary,product,component,last_change_time,dupe_of"},
			}
			page, bytesRead, err := searchPage(ctx, client, base+"/rest/bug?"+query.Encode(), remaining)
			if err != nil {
				return nil, fmt.Errorf("bugzilla: searching %s after report %d: %w", strings.Join(batch, ", "), lastID, err)
			}
			nextRequest = time.Now().Add(interval)
			requests++
			remaining -= bytesRead
			slog.Info("Bugzilla search", "requests", requests, "packages", len(batch), "reports", len(page))
			if len(page) == 0 {
				break
			}
			for _, bug := range page {
				if bug.ID <= lastID {
					return nil, fmt.Errorf("bugzilla: search did not advance beyond report %d", lastID)
				}
				lastID = bug.ID
				if !seen[bug.ID] {
					bugs = append(bugs, bug)
					seen[bug.ID] = true
				}
			}
		}
	}
	slices.SortFunc(bugs, func(first, second Bug) int { return first.ID - second.ID })
	return bugs, nil
}

func searchPage(ctx context.Context, client *http.Client, endpoint string, remaining int) ([]Bug, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "flatcar-vex")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("HTTP %d (no automatic retry; Retry-After: %q)", response.StatusCode, response.Header.Get("Retry-After"))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(remaining)+1))
	if err != nil {
		return nil, 0, err
	}
	if len(data) > remaining {
		return nil, 0, fmt.Errorf("search exceeds the %d-byte download budget", maxSnapshotBytes)
	}
	var result struct {
		Bugs    []Bug             `json:"bugs"`
		Error   bool              `json:"error"`
		Message string            `json:"message"`
		Faults  []json.RawMessage `json:"faults"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, 0, fmt.Errorf("invalid JSON response: %w", err)
	}
	if result.Error || len(result.Faults) > 0 {
		return nil, 0, fmt.Errorf("API error %q (%d faults)", result.Message, len(result.Faults))
	}
	if result.Bugs == nil {
		return nil, 0, fmt.Errorf("response has no reports array")
	}
	if err := validateBugs(result.Bugs); err != nil {
		return nil, 0, err
	}
	return result.Bugs, len(data), nil
}
