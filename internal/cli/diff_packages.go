package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/flatcar/vex-automation/internal/diff"
	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/spf13/cobra"
)

type diffPackagesOptions struct {
	oldPath string
	newPath string
	format  string
	outPath string
}

func newDiffPackagesCmd() *cobra.Command {
	var opts diffPackagesOptions
	cmd := &cobra.Command{
		Use:   "diff-packages",
		Short: "Compare the package versions of two releases",
		Long: `diff-packages compares the ebuild versions of two releases (or of two
architectures of one release) and reports every package that was added,
removed, updated or downgraded, per component.

--old and --new each take a directory of the "*_packages.txt" files Flatcar
publishes next to each image, OEM and sysext, or a single such file, or an
SPDX SBOM JSON file. A component is named after its file, e.g.
"oem-azure_packages.txt" is "oem-azure". Two single files are compared as
one component, whatever their names.

Downgrades are detected with Portage's version order, so 1.0_rc1 -> 1.0 is
an update. Identical changes across components are reported once, listing
the components. --format is json (the default) or markdown (a table).`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDiffPackages(cmd, opts)
		},
	}
	cmd.Flags().StringVar(&opts.oldPath, "old", "", "package list directory, package list or SBOM of the previous release (required)")
	cmd.Flags().StringVar(&opts.newPath, "new", "", "package list directory, package list or SBOM of the new release (required)")
	cmd.Flags().StringVar(&opts.format, "format", "json", "output format: json or markdown")
	cmd.Flags().StringVarP(&opts.outPath, "output", "o", "", "output file path (default: stdout)")
	_ = cmd.MarkFlagRequired("old")
	_ = cmd.MarkFlagRequired("new")
	return cmd
}

func runDiffPackages(cmd *cobra.Command, opts diffPackagesOptions) error {
	if opts.format != "json" && opts.format != "markdown" {
		return fmt.Errorf("--format must be json or markdown, got %q", opts.format)
	}
	oldComponents, err := loadComponents(opts.oldPath)
	if err != nil {
		return err
	}
	newComponents, err := loadComponents(opts.newPath)
	if err != nil {
		return err
	}
	if !isDir(opts.oldPath) && !isDir(opts.newPath) {
		oldComponents = map[string]sbom.Document{componentName(opts.newPath): oldComponents[componentName(opts.oldPath)]}
	}

	result, err := diff.ComparePackages(oldComponents, newComponents)
	if err != nil {
		return err
	}
	if opts.format == "markdown" {
		return writeOutput(cmd, opts.outPath, []byte(diff.FormatPackageChanges(result)))
	}
	return writeJSON(cmd, opts.outPath, result)
}

// loadComponents loads every "*_packages.txt" file of a directory, or a
// single package list or SBOM, keyed by component name.
func loadComponents(path string) (map[string]sbom.Document, error) {
	files := []string{path}
	if isDir(path) {
		var err error
		files, err = filepath.Glob(filepath.Join(path, "*_packages.txt"))
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("no *_packages.txt file in directory %q", path)
		}
	}
	components := map[string]sbom.Document{}
	for _, file := range files {
		load := sbom.LoadPackageList
		if strings.HasSuffix(file, ".json") {
			load = sbom.Load
		}
		doc, err := load(file)
		if err != nil {
			return nil, err
		}
		components[componentName(file)] = doc
	}
	return components, nil
}

// componentName names a component after its file:
// "oem-azure_packages.txt" and "oem-azure_sbom.json" are "oem-azure".
func componentName(path string) string {
	name := filepath.Base(path)
	for _, suffix := range []string{"_packages.txt", "_sbom.json", ".json", ".txt"} {
		if trimmed, found := strings.CutSuffix(name, suffix); found {
			return trimmed
		}
	}
	return name
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
