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
