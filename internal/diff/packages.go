package diff

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/flatcar/vex-automation/internal/portage"
	"github.com/flatcar/vex-automation/internal/sbom"
)

// ChangeKind says how a package changed between two releases.
type ChangeKind string

const (
	// ChangeAdded means the package is only in the new release.
	ChangeAdded ChangeKind = "added"
	// ChangeRemoved means the package is only in the old release.
	ChangeRemoved ChangeKind = "removed"
	// ChangeUpdated means the newest version went up, or the versions
	// changed but the newest one stayed.
	ChangeUpdated ChangeKind = "updated"
	// ChangeDowngraded means the newest version went down.
	ChangeDowngraded ChangeKind = "downgraded"
)

// PackageResult is the outcome of ComparePackages, encoded as the
// "flatcar-vex diff-packages" JSON document.
type PackageResult struct {
	AddedComponents   []string        `json:"added_components"`
	RemovedComponents []string        `json:"removed_components"`
	Changes           []PackageChange `json:"changes"`
}

// PackageChange is one change of one package, with every component where
// the package changed the same way.
type PackageChange struct {
	Package string     `json:"package"`
	Kind    ChangeKind `json:"kind"`
	// Old and New are all versions of the package in the component, as a
	// package can be installed in several slots.
	Old        []string `json:"old"`
	New        []string `json:"new"`
	Components []string `json:"components"`
}

// ComparePackages compares the ebuild versions of two releases, given as
// documents per component (e.g. "flatcar_production_image", "oem-azure").
// A component missing on one side counts as empty there, so its packages
// are reported as added or removed.
func ComparePackages(oldComponents, newComponents map[string]sbom.Document) (PackageResult, error) {
	result := PackageResult{AddedComponents: []string{}, RemovedComponents: []string{}, Changes: []PackageChange{}}
	byChange := map[string]*PackageChange{}
	for _, component := range slices.Sorted(maps.Keys(mergeKeys(oldComponents, newComponents))) {
		oldDoc, inOld := oldComponents[component]
		newDoc, inNew := newComponents[component]
		switch {
		case !inOld:
			result.AddedComponents = append(result.AddedComponents, component)
		case !inNew:
			result.RemovedComponents = append(result.RemovedComponents, component)
		}

		oldVersions, newVersions := ebuildVersions(oldDoc), ebuildVersions(newDoc)
		for name := range mergeKeys(oldVersions, newVersions) {
			change, err := comparePackage(name, oldVersions[name], newVersions[name])
			if err != nil {
				return PackageResult{}, err
			}
			if change.Kind == "" {
				continue
			}
			id := fmt.Sprint(change.Package, change.Kind, change.Old, change.New)
			if byChange[id] == nil {
				byChange[id] = &change
			}
			byChange[id].Components = append(byChange[id].Components, component)
		}
	}

	for _, change := range byChange {
		result.Changes = append(result.Changes, *change)
	}
	slices.SortFunc(result.Changes, func(a, b PackageChange) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Kind, b.Kind),
			slices.Compare(a.Old, b.Old), slices.Compare(a.New, b.New))
	})
	return result, nil
}

// comparePackage returns a change with an empty Kind if the versions are
// the same. A downgrade is when the newest version went down.
func comparePackage(name string, oldVersions, newVersions []string) (PackageChange, error) {
	change := PackageChange{Package: name, Old: slices.Clone(oldVersions), New: slices.Clone(newVersions)}
	switch {
	case slices.Equal(oldVersions, newVersions):
	case len(oldVersions) == 0:
		change.Kind, change.Old = ChangeAdded, []string{}
	case len(newVersions) == 0:
		change.Kind, change.New = ChangeRemoved, []string{}
	default:
		oldNewest, err := newest(oldVersions)
		if err != nil {
			return PackageChange{}, fmt.Errorf("comparing versions of %s: %w", name, err)
		}
		newNewest, err := newest(newVersions)
		if err != nil {
			return PackageChange{}, fmt.Errorf("comparing versions of %s: %w", name, err)
		}
		change.Kind = ChangeUpdated
		if order, _ := portage.Compare(newNewest, oldNewest); order < 0 {
			change.Kind = ChangeDowngraded
		}
	}
	return change, nil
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

func mergeKeys[V any](a, b map[string]V) map[string]bool {
	keys := map[string]bool{}
	for key := range a {
		keys[key] = true
	}
	for key := range b {
		keys[key] = true
	}
	return keys
}

// FormatPackageChanges renders result as a Markdown table, one row per
// change.
func FormatPackageChanges(result PackageResult) string {
	var out strings.Builder
	out.WriteString("## Package changes\n\n")
	if len(result.AddedComponents) > 0 {
		fmt.Fprintf(&out, "Added components: %s\n\n", strings.Join(result.AddedComponents, ", "))
	}
	if len(result.RemovedComponents) > 0 {
		fmt.Fprintf(&out, "Removed components: %s\n\n", strings.Join(result.RemovedComponents, ", "))
	}
	if len(result.Changes) == 0 {
		out.WriteString("No package changed.\n")
		return out.String()
	}
	out.WriteString("| Package | Change | Old | New | Components |\n|---|---|---|---|---|\n")
	for _, change := range result.Changes {
		kind := string(change.Kind)
		if change.Kind == ChangeDowngraded {
			kind = "**downgraded**"
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s |\n", change.Package, kind,
			strings.Join(change.Old, ", "), strings.Join(change.New, ", "), strings.Join(change.Components, ", "))
	}
	return out.String()
}
