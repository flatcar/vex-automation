package bugzilla

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"golang.org/x/sync/errgroup"
)

const (
	pageSize         = 100
	maxPages         = 1000
	commentBatchSize = 50
	maxResponseBytes = 16 << 20
)

// Client reads public data only. BaseURL can select a mirror or test server.
type Client struct {
	BaseURL    string
	httpClient *http.Client
}

// Fetch reads every bug state and all comments, failing on incomplete input.
func (c *Client) Fetch(ctx context.Context) (Snapshot, error) {
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	if err := validateBaseURL(base); err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{SchemaVersion: 1, BaseURL: base, Product: Product, Component: Component, Started: time.Now().UTC()}
	client := c.httpClient
	if client == nil {
		retry := retryablehttp.NewClient()
		retry.Logger = nil
		retry.RetryMax = 3
		retry.HTTPClient.Timeout = 45 * time.Second
		client = retry.StandardClient()
	}
	bugs, err := fetchBugs(ctx, client, base)
	if err != nil {
		return Snapshot{}, err
	}
	if err := fetchComments(ctx, client, base, bugs); err != nil {
		return Snapshot{}, err
	}
	snapshot.Bugs, snapshot.Complete, snapshot.Completed = bugs, true, time.Now().UTC()
	return snapshot, snapshot.Validate()
}

func fetchBugs(ctx context.Context, client *http.Client, base string) ([]Bug, error) {
	bugs := []Bug{}
	seen := map[int]bool{}
	offset := 0
	for page := 0; page < maxPages; page++ {
		query := url.Values{
			"product": {Product}, "component": {Component}, "limit": {strconv.Itoa(pageSize)},
			"offset": {strconv.Itoa(offset)}, "order": {"bug_id"},
			"include_fields": {"id,alias,summary,product,component,status,resolution,creation_time,last_change_time,url,see_also,dupe_of"},
		}
		var response struct {
			Bugs *[]Bug `json:"bugs"`
		}
		if err := getJSON(ctx, client, base+"/rest/bug?"+query.Encode(), &response); err != nil {
			return nil, err
		}
		if response.Bugs == nil {
			return nil, fmt.Errorf("bugzilla: search response has no bugs array")
		}
		batch := *response.Bugs
		if len(batch) == 0 {
			slices.SortFunc(bugs, func(a, b Bug) int { return a.ID - b.ID })
			return bugs, nil
		}
		added := 0
		for _, bug := range batch {
			if seen[bug.ID] {
				continue
			}
			seen[bug.ID], added = true, added+1
			bugs = append(bugs, bug)
		}
		if added == 0 {
			return nil, fmt.Errorf("bugzilla: search repeated a page without new bugs at offset %d", offset)
		}
		offset += len(batch)
	}
	return nil, fmt.Errorf("bugzilla: search exceeded %d pages", maxPages)
}

func fetchComments(ctx context.Context, client *http.Client, base string, bugs []Bug) error {
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(4)
	for start := 0; start < len(bugs); start += commentBatchSize {
		batch := bugs[start:min(start+commentBatchSize, len(bugs))]
		group.Go(func() error {
			query := url.Values{"include_fields": {"bugs,comments,id,count,creation_time,text,is_private"}}
			for _, bug := range batch {
				query.Add("ids", strconv.Itoa(bug.ID))
			}
			var response struct {
				Bugs map[string]struct {
					Comments *[]Comment `json:"comments"`
				} `json:"bugs"`
			}
			endpoint := fmt.Sprintf("%s/rest/bug/%d/comment?%s", base, batch[0].ID, query.Encode())
			if err := getJSON(ctx, client, endpoint, &response); err != nil {
				return err
			}
			for i := range batch {
				comments := response.Bugs[strconv.Itoa(batch[i].ID)].Comments
				if comments == nil {
					return fmt.Errorf("bugzilla: missing comments for bug %d", batch[i].ID)
				}
				batch[i].Comments = *comments
			}
			return nil
		})
	}
	return group.Wait()
}

func getJSON(ctx context.Context, client *http.Client, endpoint string, target any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "flatcar-vex")
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("bugzilla: GET: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("bugzilla: GET returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("bugzilla: reading response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("bugzilla: response exceeds %d bytes", maxResponseBytes)
	}
	var envelope struct {
		Error   bool              `json:"error"`
		Message string            `json:"message"`
		Faults  []json.RawMessage `json:"faults"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return fmt.Errorf("bugzilla: invalid JSON response: %w", err)
	}
	if envelope.Error || len(envelope.Faults) > 0 {
		return fmt.Errorf("bugzilla: API error %q (%d faults)", envelope.Message, len(envelope.Faults))
	}
	if err := json.Unmarshal(data, target); err != nil {
		return fmt.Errorf("bugzilla: invalid response fields: %w", err)
	}
	return nil
}
