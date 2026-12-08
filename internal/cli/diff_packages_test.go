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

func execDiffPackages(t *testing.T, oldDir, newDir string, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(append([]string{"diff-packages", "--old", oldDir, "--new", newDir}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestDiffPackagesCmd(t *testing.T) {
	dir := t.TempDir()
	oldDir, newDir := filepath.Join(dir, "release[old]"), filepath.Join(dir, "new")
	for _, d := range []string{oldDir, newDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(oldDir, "flatcar_production_image_packages.txt"), "sys-apps/systemd-255.4::coreos-overlay\n")
	writeTestFile(t, filepath.Join(oldDir, "oem-old_packages.txt"), "app-misc/legacy-1::coreos-overlay\n")
	writeTestFile(t, filepath.Join(oldDir, "notes.txt"), "not a package list\n")
	writeTestFile(t, filepath.Join(newDir, "flatcar_production_image_packages.txt"), "sys-apps/systemd-256.1::coreos-overlay\n")

	out, err := execDiffPackages(t, oldDir, newDir)
	if err != nil {
		t.Fatal(err)
	}
	var changes []diff.PackageChange
	if err := json.Unmarshal([]byte(out), &changes); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	want := "[{flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]} {oem-old app-misc/legacy ebuild removed [1] []}]"
	if got := fmt.Sprint(changes); got != want {
		t.Fatalf("changes = %s, want %s", got, want)
	}
}

func TestDiffPackagesCmdMarkdown(t *testing.T) {
	dir := t.TempDir()
	oldDir, newDir := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	for _, d := range []string{oldDir, newDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(d, "flatcar_production_image_packages.txt"), "sys-apps/systemd-255.4::coreos-overlay\n")
	}
	writeTestFile(t, filepath.Join(oldDir, "oem-old_packages.txt"), "app-misc/legacy-1::coreos-overlay\n")

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--format", "markdown"}, "* removed\n  * oem-old: removed.\n"},
		{[]string{"--format", "markdown", "--all-packages"}, "* removed\n  * app-misc/legacy (oem-old)\n"},
		{[]string{"--format", "markdown", "--ignore-missing-components"}, "No package changes.\n"},
	} {
		out, err := execDiffPackages(t, oldDir, newDir, tc.args...)
		if err != nil {
			t.Fatal(err)
		}
		if out != tc.want {
			t.Errorf("%v: got %q, want %q", tc.args, out, tc.want)
		}
	}

	// A component that is ignored or summarized on one line is not read.
	writeTestFile(t, filepath.Join(newDir, "oem-new_sbom.json"), "not JSON")
	for args, want := range map[string]string{
		"--ignore-missing-components": "No package changes.\n",
		"--all-packages=false":        "* removed\n  * oem-old: removed.\n* added\n  * oem-new: added.\n",
	} {
		if out, err := execDiffPackages(t, oldDir, newDir, "--format", "markdown", args); err != nil || out != want {
			t.Errorf("%s with an unreadable component only one release has: out = %q, err = %v, want %q", args, out, err, want)
		}
	}

	other := filepath.Join(dir, "qlist.txt")
	writeTestFile(t, other, "sys-apps/systemd-255.4\n")
	if _, err := execDiffPackages(t, other, newDir, "--ignore-missing-components"); err == nil || !strings.Contains(err.Error(), "no component in common") {
		t.Fatalf("--ignore-missing-components without a component in common: err = %v", err)
	}

	if _, err := execDiffPackages(t, oldDir, newDir, "--format", "html"); err == nil || err.Error() != `--format must be json or markdown, got "html"` {
		t.Fatalf("err = %v", err)
	}
}

func TestDiffPackagesCmdReadsSBOMsAndSingleFiles(t *testing.T) {
	dir := t.TempDir()
	oldDir, newDir := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	for _, d := range []string{oldDir, newDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// systemd is in both files of a release, gcc only in the package lists and
	// docker only in the SBOMs.
	writeTestFile(t, filepath.Join(oldDir, "flatcar_production_image_packages.txt"), "sys-apps/systemd-255.4::coreos-overlay\nsys-devel/gcc-14.3.1::portage-stable\n")
	writeTestFile(t, filepath.Join(oldDir, "flatcar_production_image_sbom.json"), sbomJSON("old", "pkg:golang/example.com/mod@v1.9.0", "pkg:golang/example.com/dev@v1.2.3", "pkg:ebuild/sys-apps/systemd@255.4", "pkg:ebuild/app-containers/docker@27.0"))
	writeTestFile(t, filepath.Join(newDir, "flatcar_production_image_packages.txt"), "sys-apps/systemd-256.1::coreos-overlay\nsys-devel/gcc-14.3.1::portage-stable\n")
	writeTestFile(t, filepath.Join(newDir, "flatcar_production_image_sbom.json"), sbomJSON("new", "pkg:golang/example.com/mod@v1.10.0", "pkg:golang/example.com/dev@(devel)", "pkg:ebuild/sys-apps/systemd@256.1", "pkg:ebuild/app-containers/docker@28.0"))
	sbomOnlyDir := filepath.Join(dir, "sbom-only")
	if err := os.Mkdir(sbomOnlyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(sbomOnlyDir, "flatcar_production_image_sbom.json"), sbomJSON("new", "pkg:golang/example.com/mod@v1.10.0", "pkg:ebuild/sys-apps/systemd@256.1", "pkg:ebuild/app-containers/docker@28.0"))
	// An SBOM that is not compared is not read.
	brokenSBOMDir := filepath.Join(dir, "broken-sbom")
	if err := os.Mkdir(brokenSBOMDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(brokenSBOMDir, "flatcar_production_image_packages.txt"), "sys-apps/systemd-256.1::coreos-overlay\n")
	writeTestFile(t, filepath.Join(brokenSBOMDir, "flatcar_production_image_sbom.json"), "not JSON")
	qlist := filepath.Join(dir, "qlist.txt")
	writeTestFile(t, qlist, "sys-apps/systemd-255.4\nsys-devel/gcc-14.3.1\n")
	// Against a directory, a single file is the component its name gives.
	namedList := filepath.Join(dir, "flatcar_production_image.txt")
	writeTestFile(t, namedList, "sys-apps/systemd-255.4\nsys-devel/gcc-14.3.1\n")

	for _, tc := range []struct {
		oldPath, newPath, want string
	}{
		{oldDir, newDir, "[{flatcar_production_image app-containers/docker ebuild updated [27.0] [28.0]} {flatcar_production_image example.com/dev golang downgraded [v1.2.3] [(devel)]} {flatcar_production_image example.com/mod golang updated [v1.9.0] [v1.10.0]} {flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]}]"},
		{qlist, filepath.Join(newDir, "flatcar_production_image_packages.txt"), "[{flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]}]"},
		{qlist, filepath.Join(newDir, "flatcar_production_image_sbom.json"), "[{flatcar_production_image app-containers/docker ebuild added [] [28.0]} {flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]} {flatcar_production_image sys-devel/gcc ebuild removed [14.3.1] []}]"},
		{oldDir, sbomOnlyDir, "[{flatcar_production_image app-containers/docker ebuild updated [27.0] [28.0]} {flatcar_production_image example.com/dev golang removed [v1.2.3] []} {flatcar_production_image example.com/mod golang updated [v1.9.0] [v1.10.0]} {flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]}]"},
		{namedList, newDir, "[{flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]}]"},
		{filepath.Join(oldDir, "flatcar_production_image_packages.txt"), newDir, "[{flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]}]"},
		{filepath.Join(oldDir, "flatcar_production_image_packages.txt"), brokenSBOMDir, "[{flatcar_production_image sys-apps/systemd ebuild updated [255.4] [256.1]} {flatcar_production_image sys-devel/gcc ebuild removed [14.3.1] []}]"},
	} {
		out, err := execDiffPackages(t, tc.oldPath, tc.newPath)
		if err != nil {
			t.Fatal(err)
		}
		var changes []diff.PackageChange
		if err := json.Unmarshal([]byte(out), &changes); err != nil {
			t.Fatalf("output is not JSON: %v\n%s", err, out)
		}
		if got := fmt.Sprint(changes); got != tc.want {
			t.Errorf("%s vs %s: changes = %s, want %s", tc.oldPath, tc.newPath, got, tc.want)
		}
	}
}
