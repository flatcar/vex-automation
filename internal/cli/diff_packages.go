package cli

import (
	"fmt"
	"log/slog"
	"maps"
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
one component are merged. If the releases have different files for a
component, only the kinds both have are compared, as an SBOM and a package
list do not list the same ebuilds; with none in common, only ebuilds are
compared. A single file is an SPDX SBOM if its name ends in ".json", else
a package list ("category/name-version" per line, as written by
"qlist -Iv"). Two single files are compared as the same component. Against
a directory, a single file is the component its name gives, e.g.
"oem-azure_packages.txt" or "oem-azure.txt" is "oem-azure".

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
			oldSources, err := findComponents(oldPath)
			if err != nil {
				return err
			}
			newSources, err := findComponents(newPath)
			if err != nil {
				return err
			}
			if isFile(oldPath) && isFile(newPath) {
				oldSources = map[string]sources{componentName(newPath): oldSources[componentName(oldPath)]}
			}
			// A markdown summary shows a component that only one release has
			// on one line, so its files are not loaded.
			summarize := format == "markdown" && !allPackages
			removed := onlyIn(oldSources, newSources, ignoreMissing || summarize)
			added := onlyIn(newSources, oldSources, ignoreMissing || summarize)
			if ignoreMissing && len(oldSources) == 0 {
				return fmt.Errorf("the releases have no component in common: the old one has %s, the new one %s", strings.Join(removed, ", "), strings.Join(added, ", "))
			}
			if ignoreMissing || !summarize {
				removed, added = nil, nil
			}
			oldComponents, newComponents, err := loadSharedSources(oldSources, newSources)
			if err != nil {
				return err
			}
			changes, err := diff.ComparePackages(oldComponents, newComponents)
			if err != nil {
				return err
			}
			if format == "json" {
				return writeJSON(cmd, outPath, changes)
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

// sources are the file paths of one component by kind, "package list" or
// "SBOM".
type sources map[string]string

// findComponents finds the files of path as described in the diff-packages
// help, by component name.
func findComponents(path string) (map[string]sources, error) {
	if isFile(path) {
		return map[string]sources{componentName(path): {sourceKind(path): path}}, nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	components := map[string]sources{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "_packages.txt") && !strings.HasSuffix(entry.Name(), "_sbom.json") {
			continue
		}
		name := componentName(entry.Name())
		if components[name] == nil {
			components[name] = sources{}
		}
		components[name][sourceKind(entry.Name())] = filepath.Join(path, entry.Name())
	}
	if len(components) == 0 {
		return nil, fmt.Errorf("no *_packages.txt or *_sbom.json file in %q", path)
	}
	return components, nil
}

// loadSharedSources loads and merges the files of each component. For a
// component both releases have, it loads only the kinds of file both have,
// so a package that only one kind lists is not reported as added or removed.
// Without a kind in common, it keeps only the ebuilds, as package lists have
// no golang or cargo modules.
func loadSharedSources(oldSources, newSources map[string]sources) (oldComponents, newComponents map[string]sbom.Document, err error) {
	oldComponents, newComponents = map[string]sbom.Document{}, map[string]sbom.Document{}
	for name, oldFiles := range oldSources {
		if _, ok := newSources[name]; !ok {
			if oldComponents[name], err = load(oldFiles, slices.Collect(maps.Keys(oldFiles))); err != nil {
				return nil, nil, err
			}
		}
	}
	for name, newFiles := range newSources {
		oldFiles, ok := oldSources[name]
		if !ok {
			if newComponents[name], err = load(newFiles, slices.Collect(maps.Keys(newFiles))); err != nil {
				return nil, nil, err
			}
			continue
		}
		var shared []string
		for kind := range newFiles {
			if _, ok := oldFiles[kind]; ok {
				shared = append(shared, kind)
			}
		}
		oldKinds, newKinds := shared, shared
		switch {
		case len(shared) == 0:
			slog.Warn("the releases have no kind of file in common for this component: comparing only ebuilds, which may differ between package lists and SBOMs", "component", name)
			oldKinds, newKinds = slices.Collect(maps.Keys(oldFiles)), slices.Collect(maps.Keys(newFiles))
		case len(shared) < len(oldFiles) || len(shared) < len(newFiles):
			slog.Warn("the releases have different files for this component: comparing only the kinds both have", "component", name, "kinds", shared)
		}
		if oldComponents[name], err = load(oldFiles, oldKinds); err != nil {
			return nil, nil, err
		}
		if newComponents[name], err = load(newFiles, newKinds); err != nil {
			return nil, nil, err
		}
		if len(shared) == 0 {
			oldComponents[name] = sbom.Document{Ebuilds: oldComponents[name].Ebuilds}
			newComponents[name] = sbom.Document{Ebuilds: newComponents[name].Ebuilds}
		}
	}
	return oldComponents, newComponents, nil
}

// load loads and merges the given kinds of file.
func load(files sources, kinds []string) (sbom.Document, error) {
	var doc sbom.Document
	for _, kind := range kinds {
		file, err := loadComponentFile(files[kind])
		if err != nil {
			return sbom.Document{}, err
		}
		doc.Ebuilds = append(doc.Ebuilds, file.Ebuilds...)
		doc.Modules = append(doc.Modules, file.Modules...)
		doc.Skipped = append(doc.Skipped, file.Skipped...)
	}
	return doc, nil
}

func loadComponentFile(path string) (sbom.Document, error) {
	if sourceKind(path) == "SBOM" {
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

func sourceKind(path string) string {
	if strings.HasSuffix(path, ".json") {
		return "SBOM"
	}
	return "package list"
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// onlyIn returns the components of a that b does not have, sorted. With
// remove set, it also deletes them from a.
func onlyIn[V any](a, b map[string]V, remove bool) []string {
	var names []string
	for name := range a {
		if _, ok := b[name]; ok {
			continue
		}
		names = append(names, name)
		if remove {
			delete(a, name)
		}
	}
	slices.Sort(names)
	return names
}
