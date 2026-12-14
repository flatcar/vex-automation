package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/flatcar/vex-automation/internal/diff"
)

func TestGenerateCmdReusesOSVWithoutChangingStatements(t *testing.T) {
	fixture := writeDiffFixture(t)
	server, _ := newVersionedFakeOSVServer(t, diffFixtureVulns, nil)
	cacheDir := t.TempDir()
	run := func() map[string]any {
		t.Helper()
		cmd := NewRootCmd()
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs([]string{
			"generate", "--sbom", fixture.oldSBOM, "--glsa-dir", fixture.glsaDir,
			"--osv-base-url", server.URL, "--osv-cache-dir", cacheDir,
		})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := json.Unmarshal(output.Bytes(), &document); err != nil {
			t.Fatal(err)
		}
		// Generation time and the resulting canonical document ID vary on every run.
		delete(document, "timestamp")
		delete(document, "@id")
		for _, statement := range document["statements"].([]any) {
			delete(statement.(map[string]any), "timestamp")
		}
		return document
	}
	first := run()
	server.Close()
	if second := run(); !reflect.DeepEqual(first, second) {
		t.Fatalf("cached generation changed VEX content:\nfresh: %v\ncached: %v", first, second)
	}
}

func TestDiffRefreshesComparedOSVQuerySet(t *testing.T) {
	for _, mode := range []string{"partially-warm", "independently-warm"} {
		t.Run(mode, func(t *testing.T) {
			fixture := writeDiffFixture(t)
			writeTestFile(t, fixture.oldSBOM, sbomJSON("stable-4593.2.4-a1", "pkg:golang/example.com/mod@v1.0.0"))
			writeTestFile(t, fixture.newSBOM, sbomJSON("alpha-4865.0.0-a1", "pkg:golang/example.com/mod@v1.1.0"))
			var published atomic.Bool
			var lastBatchSize atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodGet {
					_, _ = fmt.Fprint(w, `{"id":"GO-1","aliases":["CVE-2026-1111"]}`)
					return
				}
				var batch struct{ Queries []json.RawMessage }
				if err := json.NewDecoder(request.Body).Decode(&batch); err != nil {
					t.Error(err)
				}
				lastBatchSize.Store(int32(len(batch.Queries)))
				results := make([]map[string]any, len(batch.Queries))
				for i := range results {
					results[i] = map[string]any{}
					if published.Load() {
						results[i]["vulns"] = []map[string]string{{"id": "GO-1"}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			}))
			defer server.Close()
			common := []string{"--glsa-dir", fixture.glsaDir, "--osv-base-url", server.URL, "--osv-cache-dir", t.TempDir()}
			warm := func(path string) {
				t.Helper()
				cmd := NewRootCmd()
				cmd.SetOut(&bytes.Buffer{})
				cmd.SetErr(&bytes.Buffer{})
				cmd.SetArgs(append([]string{"generate", "--sbom", path}, common...))
				if err := cmd.Execute(); err != nil {
					t.Fatal(err)
				}
			}
			warm(fixture.newSBOM)
			published.Store(true)
			if mode == "independently-warm" {
				warm(fixture.oldSBOM)
			}
			output, err := execDiff(t, append([]string{"--old-sbom", fixture.oldSBOM, "--new-sbom", fixture.newSBOM}, common...)...)
			if err != nil {
				t.Fatal(err)
			}
			var result diff.Result
			if err := json.Unmarshal([]byte(output), &result); err != nil {
				t.Fatal(err)
			}
			if result.Summary.Fixed != 0 || result.Summary.StillAffected != 1 || lastBatchSize.Load() != 2 {
				t.Fatalf("both versions must use a complete current query set: summary=%+v, last batch size=%d", result.Summary, lastBatchSize.Load())
			}
		})
	}
}
