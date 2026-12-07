package sbom

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// packageListLine matches "category/name-version", optionally followed by
// "::repository" as in Flatcar's package lists. The version
// follows Portage's grammar (see portage.versionPattern), so a name with a
// hyphen and digits, such as "media-fonts/font-adobe-100dpi-1.0.4", is
// split at the right hyphen.
var packageListLine = regexp.MustCompile(
	`^([^/\s]+)/([^\s:]+?)-(\d+(?:\.\d+)*[a-z]?(?:_(?:pre|p|beta|alpha|rc)\d*)*(?:-r\d+)?)(?:::\S+)?$`,
)

// LoadPackageList reads a "*_packages.txt" file that Flatcar publishes
// next to each image, OEM and sysext, one "category/name-version::repo" per
// line. The "::repo" part is optional, so the output of "qlist -Iv" works
// too. It only lists ebuilds, without purls or golang/cargo modules.
func LoadPackageList(path string) (Document, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // path is a CLI flag.
	if err != nil {
		return Document{}, fmt.Errorf("reading package list %q: %w", path, err)
	}

	doc := Document{Name: path}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		groups := packageListLine.FindStringSubmatch(line)
		if groups == nil {
			return Document{}, fmt.Errorf("package list %q, line %d: %q is not category/name-version[::repository]", path, i+1, line)
		}
		doc.Ebuilds = append(doc.Ebuilds, Package{Ecosystem: Ebuild, Category: groups[1], Name: groups[2], Version: groups[3]})
	}
	return doc, nil
}
