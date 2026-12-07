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

func TestComparePackagesRejectsBlankModuleVersions(t *testing.T) {
	module := func(version string) sbom.Document {
		return sbom.Document{Skipped: []sbom.SkippedPackage{{Version: version, Ecosystem: sbom.Golang, Module: "example.com/mod"}}}
	}
	_, err := ComparePackages(map[string]sbom.Document{"image": module("v1.2.3")}, map[string]sbom.Document{"image": module("")})
	if want := "comparing versions of golang package example.com/mod in image: blank version"; err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}

	// A blank version in both releases is not ranked.
	oldDoc, newDoc := module(""), module("")
	oldDoc.Modules = []sbom.Package{{Ecosystem: sbom.Golang, Name: "example.com/mod", Version: "v1.2.4"}}
	newDoc.Modules = []sbom.Package{{Ecosystem: sbom.Golang, Name: "example.com/mod", Version: "v1.2.3"}}
	changes, err := ComparePackages(map[string]sbom.Document{"image": oldDoc}, map[string]sbom.Document{"image": newDoc})
	if err != nil || len(changes) != 1 || changes[0].Kind != "downgraded" {
		t.Fatalf("changes = %v, err = %v, want example.com/mod downgraded", changes, err)
	}
}

func TestComparePackagesWithNilRelease(t *testing.T) {
	changes, err := ComparePackages(nil, map[string]sbom.Document{"image": ebuilds("a/b@1")})
	if err != nil || len(changes) != 1 || changes[0].Kind != "added" {
		t.Fatalf("changes = %v, err %v", changes, err)
	}
}

func TestFormatPackageChanges(t *testing.T) {
	changes := []PackageChange{
		{Component: "flatcar_production_image", Package: "a/kernel", Kind: "updated", Old: []string{"6.1"}, New: []string{"6.2"}},
		{Component: "flatcar_developer_container", Package: "a/kernel", Kind: "updated", Old: []string{"6.1"}, New: []string{"6.2"}},
		{Component: "flatcar-podman", Package: "a/down", Kind: "downgraded", Old: []string{"2"}, New: []string{"1.9"}},
		{Component: "flatcar_sdk_arm64", Package: "a/gone", Kind: "removed", Old: []string{"1"}},
		{Component: "oem-azure", Package: "a/new", Kind: "added", New: []string{"1", "2"}},
		{Component: "oem-old", Package: "a/legacy", Kind: "removed", Old: []string{"1"}},
	}
	want := `* removed
  * a/gone (arm64-usr)
  * oem-old: removed.
* added
  * a/new 1, 2 (oem-azure)
  * sysext-zfs: added.
* updated
  * a/down 2 ==> 1.9 ( DOWNGRADE !!! ) (sysext-podman)
  * a/kernel 6.1 ==> 6.2 (base,dev)
`
	if got := FormatPackageChanges(changes, []string{"oem-old"}, []string{"flatcar-zfs"}); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := FormatPackageChanges(nil, nil, nil); got != "No package changes.\n" {
		t.Fatalf("empty report = %q", got)
	}
}

func TestComparePackagesOrdersModulesBySemver(t *testing.T) {
	modules := func(versions ...string) sbom.Document {
		var doc sbom.Document
		for i, v := range versions {
			ecosystem := []sbom.Ecosystem{sbom.Golang, sbom.Golang, sbom.Cargo}[i]
			doc.Modules = append(doc.Modules, sbom.Package{Ecosystem: ecosystem, Name: fmt.Sprintf("m%d", i), Version: v})
		}
		return doc
	}
	changes, err := ComparePackages(
		map[string]sbom.Document{"image": modules("v1.9.0", "v1.10.0", "1.9.0")},
		map[string]sbom.Document{"image": modules("v1.10.0", "v1.9.0", "1.10.0")},
	)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range changes {
		got = append(got, c.Package+" "+c.Kind)
	}
	if want := "[m0 updated m1 downgraded m2 updated]"; fmt.Sprint(got) != want {
		t.Fatalf("changes = %v, want %s", got, want)
	}
}

func TestComparePackagesOrdersMalformedVersionsFirst(t *testing.T) {
	ebuilds := func(versions ...string) map[string]sbom.Document {
		var doc sbom.Document
		for _, v := range versions {
			doc.Ebuilds = append(doc.Ebuilds, sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "foo", Version: v})
		}
		return map[string]sbom.Document{"image": doc}
	}
	changes, err := ComparePackages(ebuilds("1.5_bad", "1.9", "1.10", "1.5_bad"), ebuilds("1.10", "1.5_bad", "1.9"))
	if err != nil || len(changes) != 0 {
		t.Fatalf("changes = %v, err = %v, want none", changes, err)
	}
	changes, err = ComparePackages(ebuilds(), ebuilds("1.10", "1.5_bad", "1.9", "1.0_bad"))
	if want := "[{image dev-libs/foo ebuild added [] [1.0_bad 1.5_bad 1.9 1.10]}]"; err != nil || fmt.Sprint(changes) != want {
		t.Fatalf("changes = %v, err = %v, want %s", changes, err, want)
	}
}

func TestComparePackagesModuleEdgeCases(t *testing.T) {
	module := func(ecosystem sbom.Ecosystem, name, version string) sbom.Package {
		return sbom.Package{Ecosystem: ecosystem, Name: name, Version: version}
	}
	oldDoc := sbom.Document{Modules: []sbom.Package{
		module(sbom.Golang, sbom.GoStdlib, "1.26.4"),
		module(sbom.Golang, "example.com/devel", "v1.2.3"),
		module(sbom.Golang, "shared", "1.0.0"),
		module(sbom.Cargo, "shared", "2.0.0"),
	}}
	newDoc := sbom.Document{
		Modules: []sbom.Package{
			module(sbom.Golang, sbom.GoStdlib, "1.27rc1"),
			module(sbom.Golang, "shared", "2.0.0"),
			module(sbom.Cargo, "shared", "1.0.0"),
			module(sbom.Golang, "example.com/multi", "v1.1.12"),
			module(sbom.Golang, "example.com/multi", "v1.1.7"),
			module(sbom.Golang, "example.com/multi", "v1.1.11"),
			module(sbom.Golang, "example.com/multi", "v1.1.7"),
		},
		Skipped: []sbom.SkippedPackage{{Version: "(devel)", Ecosystem: sbom.Golang, Module: "example.com/devel"}},
	}
	changes, err := ComparePackages(map[string]sbom.Document{"image": oldDoc}, map[string]sbom.Document{"image": newDoc})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range changes {
		got = append(got, fmt.Sprintf("%s %s %s %v->%v", c.Ecosystem, c.Package, c.Kind, c.Old, c.New))
	}
	want := "[golang example.com/devel downgraded [v1.2.3]->[(devel)] golang example.com/multi added []->[v1.1.7 v1.1.11 v1.1.12] cargo shared downgraded [2.0.0]->[1.0.0] golang shared updated [1.0.0]->[2.0.0] golang stdlib updated [1.26.4]->[1.27rc1]]"
	if fmt.Sprint(got) != want {
		t.Fatalf("changes = %v, want %s", got, want)
	}
}
