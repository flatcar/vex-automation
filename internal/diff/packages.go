package diff

import (
	"cmp"
	"errors"
	"fmt"
	goversion "go/version"
	"maps"
	"slices"
	"strings"

	"github.com/flatcar/vex-automation/internal/portage"
	"github.com/flatcar/vex-automation/internal/sbom"
	"golang.org/x/mod/semver"
)

// PackageChange is one package that changed in one component. Old and New
// list every version, as a package can be installed in several slots or
// binaries. Kind is "added", "removed", "updated" or "downgraded" (the
// newest version went down, by Portage's order for ebuilds, Go's for the Go
// standard library and toolchain, and semver for other modules).
type PackageChange struct {
	Component string         `json:"component"`
	Package   string         `json:"package"`
	Ecosystem sbom.Ecosystem `json:"ecosystem"`
	Kind      string         `json:"kind"`
	Old       []string       `json:"old"`
	New       []string       `json:"new"`
}

// ComparePackages compares the ebuild, golang and cargo versions of two
// releases, given as documents per component (e.g. "oem-azure"). A
// component missing on one side counts as empty.
func ComparePackages(oldComponents, newComponents map[string]sbom.Document) ([]PackageChange, error) {
	changes := []PackageChange{}
	for component := range union(oldComponents, newComponents) {
		oldPackages := installedPackages(oldComponents[component])
		newPackages := installedPackages(newComponents[component])
		for pkg := range union(oldPackages, newPackages) {
			kind, err := changeKind(pkg, oldPackages[pkg], newPackages[pkg])
			if err != nil {
				return nil, fmt.Errorf("comparing versions of %s package %s in %s: %w", pkg.ecosystem, pkg.name, component, err)
			}
			if kind != "" {
				changes = append(changes, PackageChange{Component: component, Package: pkg.name, Ecosystem: pkg.ecosystem, Kind: kind,
					Old: append([]string{}, oldPackages[pkg]...), New: append([]string{}, newPackages[pkg]...)})
			}
		}
	}
	slices.SortFunc(changes, func(a, b PackageChange) int {
		return cmp.Or(cmp.Compare(a.Component, b.Component), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Ecosystem, b.Ecosystem))
	})
	return changes, nil
}

// changeKind returns "" if the versions are the same.
func changeKind(pkg packageID, oldVersions, newVersions []string) (string, error) {
	switch {
	case slices.Equal(oldVersions, newVersions):
		return "", nil
	case len(oldVersions) == 0:
		return "added", nil
	case len(newVersions) == 0:
		return "removed", nil
	}
	// A blank version, e.g. an empty SPDX versionInfo, is unknown, so it is
	// not ranked, and a release with no other version cannot be compared.
	isBlank := func(v string) bool { return strings.TrimSpace(v) == "" }
	oldVersions = slices.DeleteFunc(slices.Clone(oldVersions), isBlank)
	newVersions = slices.DeleteFunc(slices.Clone(newVersions), isBlank)
	if len(oldVersions) == 0 || len(newVersions) == 0 {
		return "", errors.New("blank version")
	}
	compare := versionOrder(pkg)
	oldNewest, err := newest(oldVersions, compare)
	if err != nil {
		return "", err
	}
	newNewest, err := newest(newVersions, compare)
	if err != nil {
		return "", err
	}
	if order, _ := compare(newNewest, oldNewest); order < 0 {
		return "downgraded", nil
	}
	return "updated", nil
}

// installedPackages maps each package to its versions, sorted by
// versionOrder, including modules whose version, such as "(devel)", the SBOM
// loader skipped.
func installedPackages(doc sbom.Document) map[packageID][]string {
	packages := map[packageID][]string{}
	for _, pkg := range slices.Concat(doc.Ebuilds, doc.Modules) {
		packages[idOf(pkg)] = append(packages[idOf(pkg)], pkg.Version)
	}
	for _, skipped := range doc.Skipped {
		if skipped.Module != "" {
			id := packageID{ecosystem: skipped.Ecosystem, name: skipped.Module}
			packages[id] = append(packages[id], skipped.Version)
		}
	}
	for pkg, versions := range packages {
		slices.Sort(versions)
		versions = slices.Compact(versions)
		compare := versionOrder(pkg)
		parses := func(v string) bool { _, err := compare(v, v); return err == nil }
		// Versions that do not parse, such as malformed ebuild versions, go
		// first in lexical order, so the order stays consistent. This only
		// orders the list: changeKind still fails on such a version when a
		// package's versions changed between releases that both have it.
		slices.SortStableFunc(versions, func(a, b string) int {
			switch aParses, bParses := parses(a), parses(b); {
			case !aParses && !bParses:
				return 0
			case !aParses:
				return -1
			case !bParses:
				return 1
			}
			order, _ := compare(a, b)
			return order
		})
		packages[pkg] = versions
	}
	return packages
}

// versionOrder returns how versions of pkg compare. An ebuild version that
// does not parse is an error; a module version that does not fit the order,
// such as "(devel)", sorts below all others.
func versionOrder(pkg packageID) func(a, b string) (int, error) {
	switch {
	case pkg.ecosystem == sbom.Ebuild:
		return portage.Compare
	case pkg.ecosystem == sbom.Golang && (pkg.name == sbom.GoStdlib || pkg.name == sbom.GoToolchain):
		// The SBOM loader strips the "go" prefix, e.g. from "go1.27rc1".
		return func(a, b string) (int, error) { return goversion.Compare("go"+a, "go"+b), nil }
	default:
		return func(a, b string) (int, error) {
			return semver.Compare("v"+strings.TrimPrefix(a, "v"), "v"+strings.TrimPrefix(b, "v")), nil
		}
	}
}

// newest returns the highest of versions by compare's order.
func newest(versions []string, compare func(a, b string) (int, error)) (string, error) {
	highest := versions[0]
	for _, version := range versions {
		order, err := compare(version, highest)
		if err != nil {
			return "", err
		}
		if order > 0 {
			highest = version
		}
	}
	return highest, nil
}

func union[K comparable, V any](a, b map[K]V) map[K]V {
	keys := map[K]V{}
	maps.Copy(keys, a)
	maps.Copy(keys, b)
	return keys
}

// FormatPackageChanges writes changes as a Markdown list in the style of
// package-helpers' pkg-build-diff.sh, grouped into removed, added and updated
// packages. A package that changed the same way in several components is
// listed once, followed by those components. The changes of
// removedComponents and addedComponents are replaced by one line each.
func FormatPackageChanges(changes []PackageChange, removedComponents, addedComponents []string) string {
	sections := map[string]map[string][]string{"removed": {}, "added": {}, "updated": {}}
	for _, component := range removedComponents {
		sections["removed"][shortComponent(component)+": removed."] = nil
	}
	for _, component := range addedComponents {
		sections["added"][shortComponent(component)+": added."] = nil
	}
	for _, c := range changes {
		if slices.Contains(removedComponents, c.Component) || slices.Contains(addedComponents, c.Component) {
			continue
		}
		section, line := c.Kind, c.Package
		switch c.Kind {
		case "removed":
		case "added":
			line += " " + strings.Join(c.New, ", ")
		default:
			section = "updated"
			line += " " + strings.Join(c.Old, ", ") + " ==> " + strings.Join(c.New, ", ")
			if c.Kind == "downgraded" {
				line += " ( DOWNGRADE !!! )"
			}
		}
		sections[section][line] = append(sections[section][line], shortComponent(c.Component))
	}

	var out strings.Builder
	for _, section := range []string{"removed", "added", "updated"} {
		if len(sections[section]) == 0 {
			continue
		}
		fmt.Fprintf(&out, "* %s\n", section)
		for _, line := range slices.Sorted(maps.Keys(sections[section])) {
			fmt.Fprintf(&out, "  * %s", line)
			if components := sections[section][line]; components != nil {
				slices.Sort(components)
				fmt.Fprintf(&out, " (%s)", strings.Join(components, ","))
			}
			out.WriteString("\n")
		}
	}
	if out.Len() == 0 {
		return "No package changes.\n"
	}
	return out.String()
}

// shortComponent names a component like pkg-build-diff.sh does, e.g.
// "flatcar_production_image" is "base" and "flatcar-podman" is
// "sysext-podman".
func shortComponent(component string) string {
	switch component {
	case "flatcar_production_image":
		return "base"
	case "flatcar_developer_container":
		return "dev"
	case "flatcar_sdk":
		return "SDK"
	}
	if board, ok := strings.CutPrefix(component, "flatcar_sdk_"); ok {
		return board + "-usr"
	}
	if sysext, ok := strings.CutPrefix(component, "flatcar-"); ok {
		return "sysext-" + sysext
	}
	return component
}
