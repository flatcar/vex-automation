package cli

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/flatcar/vex-automation/internal/diff"
	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/spf13/cobra"
)

func newDiffPackagesCmd() *cobra.Command {
	var oldPath, newPath, outPath, format string
	var ignoreMissing, allPackages bool
	cmd := &cobra.Command{
		Use:   "diff-packages",
		Short: "Compare the package versions of two releases",
		Long: `diff-packages compares the packages of two releases and reports every
package that was added, removed, updated or downgraded, per component.
Downgrades are detected with Portage's version order, so 1.0_rc1 -> 1.0 is
an update, and with semver for golang and cargo modules (Go's release order
for the Go standard library and toolchain).

--old and --new are each a directory or a single file. A directory is read
for the "<component>_packages.txt" files Flatcar publishes next to each
image, OEM and sysext, and "<component>_sbom.json" SPDX SBOMs; both files of
one component are merged. If only one release has an SBOM for a component,
its golang and cargo modules are not compared. A single file is an SPDX SBOM if its name ends in
".json", else a package list ("category/name-version" per line, as written
by "qlist -Iv"). Two single files are compared as the same component.

--format json (the default) lists every change per component. --format
markdown writes a human-readable report in the style of package-helpers'
pkg-build-diff.sh, with a component that only one release has on one line;
--all-packages lists its packages instead. --ignore-missing-components compares
only components both releases have, e.g. when comparing amd64 to arm64.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "json" && format != "markdown" {
				return fmt.Errorf("--format must be json or markdown, got %q", format)
			}
			oldComponents, oldSBOMs, err := loadComponents(oldPath)
			if err != nil {
				return err
			}
			newComponents, newSBOMs, err := loadComponents(newPath)
			if err != nil {
				return err
			}
			if isFile(oldPath) && isFile(newPath) {
				oldComponents = map[string]sbom.Document{componentName(newPath): oldComponents[componentName(oldPath)]}
				oldSBOMs = map[string]bool{componentName(newPath): oldSBOMs[componentName(oldPath)]}
			}
			compareEbuildsOnlyWithoutBothSBOMs(oldComponents, newComponents, oldSBOMs, newSBOMs)
			removed := onlyIn(oldComponents, newComponents, ignoreMissing)
			added := onlyIn(newComponents, oldComponents, ignoreMissing)
			changes, err := diff.ComparePackages(oldComponents, newComponents)
			if err != nil {
				return err
			}
			if format == "json" {
				return writeJSON(cmd, outPath, changes)
			}
			if allPackages {
				removed, added = nil, nil
			}
			return writeOutput(cmd, outPath, []byte(diff.FormatPackageChanges(changes, removed, added)))
		},
	}
	cmd.Flags().StringVar(&oldPath, "old", "", "directory, package list or SBOM of the previous release (required)")
	cmd.Flags().StringVar(&newPath, "new", "", "directory, package list or SBOM of the new release (required)")
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "output file path (default: stdout)")
	cmd.Flags().StringVar(&format, "format", "json", "output format: json or markdown")
	cmd.Flags().BoolVar(&ignoreMissing, "ignore-missing-components", false, "only compare components that both releases have")
	cmd.Flags().BoolVar(&allPackages, "all-packages", false, "with --format markdown, list the packages of components only one release has")
	_ = cmd.MarkFlagRequired("old")
	_ = cmd.MarkFlagRequired("new")
	return cmd
}

// loadComponents loads path as described in the diff-packages help, by
// component name, and reports which components have an SBOM.
func loadComponents(path string) (map[string]sbom.Document, map[string]bool, error) {
	if isFile(path) {
		doc, err := loadComponentFile(path)
		name := componentName(path)
		return map[string]sbom.Document{name: doc}, map[string]bool{name: isSBOM(path)}, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, nil, err
	}
	components := map[string]sbom.Document{}
	sboms := map[string]bool{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "_packages.txt") && !strings.HasSuffix(entry.Name(), "_sbom.json") {
			continue
		}
		doc, err := loadComponentFile(filepath.Join(path, entry.Name()))
		if err != nil {
			return nil, nil, err
		}
		if isSBOM(entry.Name()) {
			sboms[componentName(entry.Name())] = true
		}
		component := components[componentName(entry.Name())]
		component.Ebuilds = append(component.Ebuilds, doc.Ebuilds...)
		component.Modules = append(component.Modules, doc.Modules...)
		component.Skipped = append(component.Skipped, doc.Skipped...)
		components[componentName(entry.Name())] = component
	}
	if len(components) == 0 {
		return nil, nil, fmt.Errorf("no *_packages.txt or *_sbom.json file in %q", path)
	}
	return components, sboms, nil
}

// compareEbuildsOnlyWithoutBothSBOMs drops the golang and cargo modules of
// a component that only one release has an SBOM for, as package lists have
// no modules and every module would otherwise show as added or removed.
func compareEbuildsOnlyWithoutBothSBOMs(oldComponents, newComponents map[string]sbom.Document, oldSBOMs, newSBOMs map[string]bool) {
	for name, oldDoc := range oldComponents {
		newDoc, ok := newComponents[name]
		if !ok || oldSBOMs[name] == newSBOMs[name] {
			continue
		}
		slog.Warn("only one release has an SBOM for this component: golang and cargo packages are not compared", "component", name)
		oldComponents[name] = sbom.Document{Name: oldDoc.Name, Ebuilds: oldDoc.Ebuilds}
		newComponents[name] = sbom.Document{Name: newDoc.Name, Ebuilds: newDoc.Ebuilds}
	}
}

func loadComponentFile(path string) (sbom.Document, error) {
	if isSBOM(path) {
		return sbom.Load(path)
	}
	return sbom.LoadPackageList(path)
}

// componentName returns the component a file describes, e.g. "oem-azure"
// for "oem-azure_packages.txt", or the file name without extension.
func componentName(path string) string {
	name := filepath.Base(path)
	for _, suffix := range []string{"_packages.txt", "_sbom.json", filepath.Ext(name)} {
		if component, found := strings.CutSuffix(name, suffix); found && component != "" {
			return component
		}
	}
	return name
}

func isSBOM(path string) bool {
	return strings.HasSuffix(path, ".json")
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// onlyIn returns the components of a that b does not have, sorted. With
// remove set, it deletes them from a instead.
func onlyIn(a, b map[string]sbom.Document, remove bool) []string {
	var names []string
	for name := range a {
		if _, ok := b[name]; ok {
			continue
		}
		if remove {
			delete(a, name)
		} else {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
