package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/flatcar/vex-automation/internal/diff"
	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/spf13/cobra"
)

func newDiffPackagesCmd() *cobra.Command {
	var oldDir, newDir, outPath string
	cmd := &cobra.Command{
		Use:   "diff-packages",
		Short: "Compare the package versions of two releases",
		Long: `diff-packages compares the "*_packages.txt" files Flatcar publishes next to
each image, OEM and sysext of two releases, and reports every package that
was added, removed, updated or downgraded, per component. Downgrades are
detected with Portage's version order, so 1.0_rc1 -> 1.0 is an update.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			oldComponents, err := loadPackageLists(oldDir)
			if err != nil {
				return err
			}
			newComponents, err := loadPackageLists(newDir)
			if err != nil {
				return err
			}
			changes, err := diff.ComparePackages(oldComponents, newComponents)
			if err != nil {
				return err
			}
			return writeJSON(cmd, outPath, changes)
		},
	}
	cmd.Flags().StringVar(&oldDir, "old", "", "directory with the package lists of the previous release (required)")
	cmd.Flags().StringVar(&newDir, "new", "", "directory with the package lists of the new release (required)")
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "output file path (default: stdout)")
	_ = cmd.MarkFlagRequired("old")
	_ = cmd.MarkFlagRequired("new")
	return cmd
}

// loadPackageLists loads every "<component>_packages.txt" file of dir.
func loadPackageLists(dir string) (map[string]sbom.Document, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*_packages.txt"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no *_packages.txt file in %q", dir)
	}
	components := map[string]sbom.Document{}
	for _, file := range files {
		doc, err := sbom.LoadPackageList(file)
		if err != nil {
			return nil, err
		}
		components[strings.TrimSuffix(filepath.Base(file), "_packages.txt")] = doc
	}
	return components, nil
}
