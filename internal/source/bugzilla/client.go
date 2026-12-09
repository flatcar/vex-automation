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
	"unicode"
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
func (client *Client) Fetch(ctx context.Context, packageNames []string) (Snapshot, error) {
	baseURL := strings.TrimRight(client.BaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	address, err := ParseBaseURL(baseURL)
	if err != nil {
		return Snapshot{}, err
	}
	baseURL = address.String()
	snapshot := Snapshot{
		SchemaVersion: 2,
		BaseURL:       baseURL,
		Packages:      slices.Clone(packageNames),
		Fetched:       time.Now().UTC(),
		Bugs:          []Bug{},
	}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, err
	}
	for _, character := range address.Hostname() {
		if character > unicode.MaxASCII {
			return Snapshot{}, fmt.Errorf("bugzilla: automated searches require an ASCII hostname; use --base-url with a permitted source")
		}
	}
	if strings.EqualFold(strings.TrimRight(address.Hostname(), "."), "bugs.gentoo.org") {
		return Snapshot{}, fmt.Errorf("bugzilla: Gentoo's bot policy does not permit automated REST searches without an exception (https://bugs.gentoo.org/bots.html); use --base-url with a source that permits automated searches")
	}
	slices.Sort(snapshot.Packages)
	snapshot.Packages = slices.Compact(snapshot.Packages)

	bugs, err := client.search(ctx, baseURL, snapshot.Packages)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.Bugs = bugs
	snapshot.Fetched = time.Now().UTC()
	if err := snapshot.Validate(); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

func (client *Client) search(ctx context.Context, baseURL string, packageNames []string) ([]Bug, error) {
	pauseBetweenRequests := client.interval
	if pauseBetweenRequests <= 0 {
		pauseBetweenRequests = 5 * time.Second
	}

	// Batches share one clock and budget, so switching packages cannot bypass them.
	var nextRequestAt time.Time
	requestCount := 0
	remainingBatches := (len(packageNames) + packageBatchSize - 1) / packageBatchSize
	remainingBytes := maxSnapshotBytes
	bugs := []Bug{}

	for batch := range slices.Chunk(packageNames, packageBatchSize) {
		lastBugID := 0
		for {
			if requestCount+remainingBatches > maxRequests {
				return nil, fmt.Errorf("bugzilla: search cannot complete within %d requests (requests made: %d; batches pending: %d; packages: %d)",
					maxRequests, requestCount, remainingBatches, len(packageNames))
			}
			if remainingBytes < remainingBatches*len(`{"bugs":[]}`) {
				return nil, fmt.Errorf("bugzilla: search exceeds the %d-byte download budget", maxSnapshotBytes)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Until(nextRequestAt)):
			}

			// f1/o1/v1 mean "bug_id > lastBugID"; ordering by ID makes that a cursor.
			query := url.Values{
				"product":         {Product},
				"component":       {Component},
				"summary":         batch,
				"short_desc_type": {"anywordssubstr"},
				"limit":           {strconv.Itoa(pageSize)},
				"order":           {"bug_id"},
				"f1":              {"bug_id"},
				"o1":              {"greaterthan"},
				"v1":              {strconv.Itoa(lastBugID)},
				"include_fields":  {"id,alias,summary,product,component,last_change_time,dupe_of"},
			}
			endpoint := baseURL + "/rest/bug?" + query.Encode()
			page, bytesRead, err := searchPage(ctx, endpoint, remainingBytes)
			if err != nil {
				return nil, fmt.Errorf("bugzilla: searching %s after report %d: %w", strings.Join(batch, ", "), lastBugID, err)
			}
			nextRequestAt = time.Now().Add(pauseBetweenRequests)
			requestCount++
			remainingBytes -= bytesRead
			slog.Info("Bugzilla search", "requests", requestCount, "packages", len(batch), "reports", len(page))

			// Bugzilla may cap pages below our limit. Only an empty page ends a batch.
			if len(page) == 0 {
				remainingBatches--
				break
			}
			for _, bug := range page {
				if bug.ID <= lastBugID {
					return nil, fmt.Errorf("bugzilla: search did not advance beyond report %d", lastBugID)
				}
				lastBugID = bug.ID
				bugs = append(bugs, bug)
			}
		}
	}
	return mergeReports(bugs), nil
}

func searchPage(ctx context.Context, endpoint string, remainingBytes int) ([]Bug, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "flatcar-vex")

	// Fresh HTTP/1 connections and no redirects keep net/http from issuing
	// hidden requests outside the caller's pacing and request budget.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	httpClient := &http.Client{
		Timeout: 45 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			DisableKeepAlives: true,
			Protocols:         protocols,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("HTTP %d (no automatic retry; Retry-After: %q)", response.StatusCode, response.Header.Get("Retry-After"))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(remainingBytes)+1))
	if err != nil {
		return nil, 0, err
	}
	if len(data) > remainingBytes {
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
