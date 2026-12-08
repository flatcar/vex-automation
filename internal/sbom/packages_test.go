package sbom

import (
	"fmt"
	"testing"
)

func TestLoadPackageList(t *testing.T) {
	path := writeTemp(t, "flatcar_production_image_packages.txt", `acct-group/adm-0-r3::portage-stable
media-fonts/font-adobe-100dpi-1.0.4::portage-stable
virtual/pkgconfig-3::portage-stable

sys-apps/systemd-255.4_rc1-r2::coreos-overlay
app-misc/qlist-style-1.0
`)
	doc, err := LoadPackageList(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, pkg := range doc.Ebuilds {
		got = append(got, fmt.Sprintf("%s %s %s", pkg.Ecosystem, pkg.FullName(), pkg.Version))
	}
	want := "[ebuild acct-group/adm 0-r3 ebuild media-fonts/font-adobe-100dpi 1.0.4 ebuild virtual/pkgconfig 3 ebuild sys-apps/systemd 255.4_rc1-r2 ebuild app-misc/qlist-style 1.0]"
	if fmt.Sprint(got) != want {
		t.Fatalf("ebuilds = %v, want %s", got, want)
	}
}

func TestLoadPackageListRejectsMalformedLines(t *testing.T) {
	tests := map[string]string{
		"no version":                     "sys-apps/systemd::portage-stable\n",
		"no category":                    "systemd-255.4::portage-stable\n",
		"no version, numeric repository": "sys-apps/systemd::repo-2\n",
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadPackageList(writeTemp(t, "packages.txt", content)); err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}
