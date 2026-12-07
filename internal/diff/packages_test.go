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
		"image":   ebuilds("a/same@1", "a/rc@1.0_rc1", "a/zero@1.1", "a/down@2", "a/gone@1", "a/slot@3.11", "a/slot@3.12"),
		"oem-old": ebuilds("a/legacy@1"),
	}
	newComponents := map[string]sbom.Document{
		"image":  ebuilds("a/same@1", "a/rc@1.0", "a/zero@1.02", "a/down@1.9", "a/new@1", "a/slot@3.12", "a/slot@3.13"),
		"sysext": ebuilds("a/tool@1"),
	}
	changes, err := ComparePackages(oldComponents, newComponents)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, c := range changes {
		got = append(got, fmt.Sprintf("%s %s %s %v->%v", c.Component, c.Package, c.Kind, c.Old, c.New))
	}
	want := []string{
		"image a/down downgraded [2]->[1.9]",
		"image a/gone removed [1]->[]",
		"image a/new added []->[1]",
		"image a/rc updated [1.0_rc1]->[1.0]",
		"image a/slot updated [3.11 3.12]->[3.12 3.13]",
		// Portage reads "1.02" as a decimal fraction, so it is below "1.1".
		"image a/zero downgraded [1.1]->[1.02]",
		"oem-old a/legacy removed [1]->[]",
		"sysext a/tool added []->[1]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("changes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestComparePackagesRejectsUnparseableVersions(t *testing.T) {
	_, err := ComparePackages(map[string]sbom.Document{"image": ebuilds("a/b@1")}, map[string]sbom.Document{"image": ebuilds("a/b@x")})
	if err == nil || !strings.Contains(err.Error(), "a/b") {
		t.Fatalf("err = %v, want it to name a/b", err)
	}
}

func TestComparePackagesWithNilRelease(t *testing.T) {
	changes, err := ComparePackages(nil, map[string]sbom.Document{"image": ebuilds("a/b@1")})
	if err != nil || len(changes) != 1 || changes[0].Kind != "added" {
		t.Fatalf("changes = %v, err %v", changes, err)
	}
}
