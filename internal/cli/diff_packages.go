package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/flatcar/vex-automation/internal/diff"
	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/spf13/cobra"
)

func newDiffPackagesCmd() *cobra.Command {
	var oldDir, newDir, outPath, format string
	var ignoreMissing, allPackages bool
	cmd := &cobra.Command{
		Use:   "diff-packages",
		Short: "Compare the package versions of two releases",
		Long: `diff-packages compares the "*_packages.txt" files Flatcar publishes next to
each image, OEM and sysext of two releases, and reports every package that
was added, removed, updated or downgraded, per component. Downgrades are
detected with Portage's version order, so 1.0_rc1 -> 1.0 is an update.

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
			oldComponents, err := loadPackageLists(oldDir)
			if err != nil {
				return err
			}
			newComponents, err := loadPackageLists(newDir)
			if err != nil {
				return err
			}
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
	cmd.Flags().StringVar(&oldDir, "old", "", "directory with the package lists of the previous release (required)")
	cmd.Flags().StringVar(&newDir, "new", "", "directory with the package lists of the new release (required)")
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "output file path (default: stdout)")
	cmd.Flags().StringVar(&format, "format", "json", "output format: json or markdown")
	cmd.Flags().BoolVar(&ignoreMissing, "ignore-missing-components", false, "only compare components that both releases have")
	cmd.Flags().BoolVar(&allPackages, "all-packages", false, "with --format markdown, list the packages of components only one release has")
	_ = cmd.MarkFlagRequired("old")
	_ = cmd.MarkFlagRequired("new")
	return cmd
}

// loadPackageLists loads every "<component>_packages.txt" file of dir.
func loadPackageLists(dir string) (map[string]sbom.Document, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	components := map[string]sbom.Document{}
	for _, entry := range entries {
		component, found := strings.CutSuffix(entry.Name(), "_packages.txt")
		if !found {
			continue
		}
		doc, err := sbom.LoadPackageList(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		components[component] = doc
	}
	if len(components) == 0 {
		return nil, fmt.Errorf("no *_packages.txt file in %q", dir)
	}
	return components, nil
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
