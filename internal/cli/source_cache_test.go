package cli

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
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
