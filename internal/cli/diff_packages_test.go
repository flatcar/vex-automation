package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flatcar/vex-automation/internal/diff"
)

func execDiffPackages(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(append([]string{"diff-packages"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func changesOf(t *testing.T, out string) []string {
	t.Helper()
	var result diff.PackageResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	var changes []string
	for _, c := range result.Changes {
		changes = append(changes, fmt.Sprintf("%s %s %v", c.Package, c.Kind, c.Components))
	}
	return changes
}

func TestDiffPackagesCmdDirectories(t *testing.T) {
	dir := t.TempDir()
	oldDir, newDir := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	for _, d := range []string{oldDir, newDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(oldDir, "flatcar_production_image_packages.txt"), "sys-apps/systemd-255.4::coreos-overlay\n")
	writeTestFile(t, filepath.Join(oldDir, "oem-old_packages.txt"), "app-misc/legacy-1::coreos-overlay\n")
	writeTestFile(t, filepath.Join(oldDir, "notes.txt"), "not a package list\n")
	writeTestFile(t, filepath.Join(newDir, "flatcar_production_image_packages.txt"), "sys-apps/systemd-256.1::coreos-overlay\n")

	out, err := execDiffPackages(t, "--old", oldDir, "--new", newDir)
	if err != nil {
		t.Fatal(err)
	}
	want := "[app-misc/legacy removed [oem-old] sys-apps/systemd updated [flatcar_production_image]]"
	if got := fmt.Sprint(changesOf(t, out)); got != want {
		t.Fatalf("changes = %s, want %s", got, want)
	}

	outPath := filepath.Join(dir, "report.md")
	if _, err := execDiffPackages(t, "--old", oldDir, "--new", newDir, "--format", "markdown", "-o", outPath); err != nil {
		t.Fatal(err)
	}
	if report, err := os.ReadFile(outPath); err != nil || !strings.Contains(string(report), "| sys-apps/systemd | updated | 255.4 | 256.1 |") {
		t.Fatalf("markdown report = %q, err %v", report, err)
	}
}

// An SBOM and a package list of the same image, with different file
// names, are compared as one component.
func TestDiffPackagesCmdSingleFiles(t *testing.T) {
	dir := t.TempDir()
	oldSBOM := filepath.Join(dir, "old_sbom.json")
	newList := filepath.Join(dir, "flatcar_production_image_packages.txt")
	writeTestFile(t, oldSBOM, sbomJSON("stable-4593.2.4-a1", "pkg:ebuild/sys-apps/systemd@255.4", "pkg:golang/example.com/mod@v1.0.0"))
	writeTestFile(t, newList, "sys-apps/systemd-255.4::coreos-overlay\napp-misc/new-1::coreos-overlay\n")

	out, err := execDiffPackages(t, "--old", oldSBOM, "--new", newList)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fmt.Sprint(changesOf(t, out)), "[app-misc/new added [flatcar_production_image]]"; got != want {
		t.Fatalf("changes = %s, want %s", got, want)
	}
}

func TestDiffPackagesCmdErrors(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "a_packages.txt")
	writeTestFile(t, list, "sys-apps/systemd-255.4::coreos-overlay\n")
	empty := filepath.Join(dir, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing new", []string{"--old", list}, "new"},
		{"unknown format", []string{"--old", list, "--new", list, "--format", "yaml"}, "--format"},
		{"unreadable list", []string{"--old", "/nonexistent", "--new", list}, "/nonexistent"},
		{"directory without lists", []string{"--old", empty, "--new", list}, "no *_packages.txt"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := execDiffPackages(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}
