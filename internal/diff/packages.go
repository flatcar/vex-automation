package diff

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/flatcar/vex-automation/internal/portage"
	"github.com/flatcar/vex-automation/internal/sbom"
)

// PackageChange is one package that changed in one component. Old and New
// list every version, as a package can be installed in several slots. Kind
// is "added", "removed", "updated" or "downgraded" (the newest version went
// down by Portage's order).
type PackageChange struct {
	Component string   `json:"component"`
	Package   string   `json:"package"`
	Kind      string   `json:"kind"`
	Old       []string `json:"old"`
	New       []string `json:"new"`
}

// ComparePackages compares the ebuild versions of two releases, given as
// documents per component (e.g. "oem-azure"). A component missing on one
// side counts as empty.
func ComparePackages(oldComponents, newComponents map[string]sbom.Document) ([]PackageChange, error) {
	changes := []PackageChange{}
	for component := range union(oldComponents, newComponents) {
		oldVersions := ebuildVersions(oldComponents[component])
		newVersions := ebuildVersions(newComponents[component])
		for name := range union(oldVersions, newVersions) {
			kind, err := changeKind(oldVersions[name], newVersions[name])
			if err != nil {
				return nil, fmt.Errorf("comparing versions of %s: %w", name, err)
			}
			if kind != "" {
				changes = append(changes, PackageChange{component, name, kind,
					append([]string{}, oldVersions[name]...), append([]string{}, newVersions[name]...)})
			}
		}
	}
	slices.SortFunc(changes, func(a, b PackageChange) int {
		return cmp.Or(cmp.Compare(a.Component, b.Component), cmp.Compare(a.Package, b.Package))
	})
	return changes, nil
}

// changeKind returns "" if the versions are the same.
func changeKind(oldVersions, newVersions []string) (string, error) {
	switch {
	case slices.Equal(oldVersions, newVersions):
		return "", nil
	case len(oldVersions) == 0:
		return "added", nil
	case len(newVersions) == 0:
		return "removed", nil
	}
	oldNewest, err := newest(oldVersions)
	if err != nil {
		return "", err
	}
	newNewest, err := newest(newVersions)
	if err != nil {
		return "", err
	}
	if order, _ := portage.Compare(newNewest, oldNewest); order < 0 {
		return "downgraded", nil
	}
	return "updated", nil
}

// ebuildVersions maps each ebuild's full name to its sorted versions.
func ebuildVersions(doc sbom.Document) map[string][]string {
	versions := map[string][]string{}
	for _, pkg := range doc.Ebuilds {
		versions[pkg.FullName()] = append(versions[pkg.FullName()], pkg.Version)
	}
	for name, list := range versions {
		slices.Sort(list)
		versions[name] = slices.Compact(list)
	}
	return versions
}

// newest returns the highest of versions by Portage order.
func newest(versions []string) (string, error) {
	highest := versions[0]
	for _, version := range versions {
		order, err := portage.Compare(version, highest)
		if err != nil {
			return "", err
		}
		if order > 0 {
			highest = version
		}
	}
	return highest, nil
}

func union[V any](a, b map[string]V) map[string]V {
	keys := map[string]V{}
	maps.Copy(keys, a)
	maps.Copy(keys, b)
	return keys
}
