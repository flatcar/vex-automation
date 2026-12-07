package diff

import (
	"fmt"
	"strings"
	"testing"

	"github.com/flatcar/vex-automation/internal/sbom"
)

func ebuilds(atoms ...string) sbom.Document {
	var doc sbom.Document
	for _, atom := range atoms {
		name, version, _ := strings.Cut(atom, "@")
		category, name, _ := strings.Cut(name, "/")
		doc.Ebuilds = append(doc.Ebuilds, sbom.Package{Ecosystem: sbom.Ebuild, Category: category, Name: name, Version: version})
	}
	return doc
}

func TestComparePackages(t *testing.T) {
	oldComponents := map[string]sbom.Document{
		"image":     ebuilds("a/same@1", "a/rc@1.0_rc1", "a/zero@1.1", "a/down@2", "a/gone@1", "a/slot@3.11", "a/slot@3.12"),
		"oem-azure": ebuilds("a/rc@1.0_rc1", "a/agent@1"),
		"oem-old":   ebuilds("a/legacy@1"),
	}
	newComponents := map[string]sbom.Document{
		"image":     ebuilds("a/same@1", "a/rc@1.0", "a/zero@1.02", "a/down@1.9", "a/new@1", "a/slot@3.12", "a/slot@3.13"),
		"oem-azure": ebuilds("a/rc@1.0", "a/agent@1"),
		"sysext":    ebuilds("a/tool@1"),
	}
	result, err := ComparePackages(oldComponents, newComponents)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, c := range result.Changes {
		got = append(got, fmt.Sprintf("%s %s %v->%v %v", c.Package, c.Kind, c.Old, c.New, c.Components))
	}
	want := []string{
		"a/down downgraded [2]->[1.9] [image]",
		"a/gone removed [1]->[] [image]",
		"a/legacy removed [1]->[] [oem-old]",
		"a/new added []->[1] [image]",
		"a/rc updated [1.0_rc1]->[1.0] [image oem-azure]",
		"a/slot updated [3.11 3.12]->[3.12 3.13] [image]",
		"a/tool added []->[1] [sysext]",
		// Portage reads "1.02" as a decimal fraction, so it is below "1.1".
		"a/zero downgraded [1.1]->[1.02] [image]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("changes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if fmt.Sprint(result.AddedComponents, result.RemovedComponents) != "[sysext] [oem-old]" {
		t.Errorf("added, removed components = %v, %v", result.AddedComponents, result.RemovedComponents)
	}
}

func TestComparePackagesRejectsUnparseableVersions(t *testing.T) {
	_, err := ComparePackages(map[string]sbom.Document{"image": ebuilds("a/b@1")}, map[string]sbom.Document{"image": ebuilds("a/b@x")})
	if err == nil || !strings.Contains(err.Error(), "a/b") {
		t.Fatalf("err = %v, want it to name a/b", err)
	}
}

func TestFormatPackageChanges(t *testing.T) {
	result := PackageResult{
		RemovedComponents: []string{"oem-old"},
		Changes: []PackageChange{
			{Package: "a/down", Kind: ChangeDowngraded, Old: []string{"2"}, New: []string{"1.9"}, Components: []string{"image"}},
			{Package: "a/new", Kind: ChangeAdded, Old: []string{}, New: []string{"1"}, Components: []string{"image", "sysext"}},
		},
	}
	want := "## Package changes\n\n" +
		"Removed components: oem-old\n\n" +
		"| Package | Change | Old | New | Components |\n|---|---|---|---|---|\n" +
		"| a/down | **downgraded** | 2 | 1.9 | image |\n" +
		"| a/new | added |  | 1 | image, sysext |\n"
	if got := FormatPackageChanges(result); got != want {
		t.Fatalf("FormatPackageChanges =\n%s\nwant\n%s", got, want)
	}
	if got := FormatPackageChanges(PackageResult{}); !strings.Contains(got, "No package changed.") {
		t.Errorf("empty result = %q", got)
	}
}
