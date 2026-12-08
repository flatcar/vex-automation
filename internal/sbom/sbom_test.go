package sbom

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const sampleSBOM = `{
  "spdxVersion": "SPDX-2.3",
  "name": "/home/sdk/trunk/src/build/images/amd64-usr/stable-4593.2.4-a1/rootfs-with-sysext-pkgs",
  "packages": [
    {
      "name": "fuse",
      "versionInfo": "3.17.0",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:ebuild/sys-fs/fuse@3.17.0"}
      ]
    },
    {
      "name": "some-go-module",
      "versionInfo": "v1.2.3",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/example.com/some-go-module@v1.2.3"}
      ]
    },
    {
      "name": "some-crate",
      "versionInfo": "2.0.0",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:cargo/some-crate@2.0.0"}
      ]
    },
    {
      "name": "devel-internal-pkg",
      "versionInfo": "(devel)",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/../internal-pkg@(devel)"}
      ]
    },
    {
      "name": "encoded-relative-pkg",
      "versionInfo": "v1.0.0",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/%2E%2E/api@v1.0.0"}
      ]
    },
    {
      "name": "malformed-ebuild",
      "versionInfo": "1.0",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:ebuild/no-slash@1.0"}
      ]
    },
    {
      "name": "no-version-golang",
      "versionInfo": "",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/example.com/no-version"}
      ]
    },
    {
      "name": "versionless-purl",
      "versionInfo": "v1.4.0",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/example.com/versionless"}
      ]
    },
    {
      "name": "other-ref-type",
      "versionInfo": "1.0",
      "externalRefs": [
        {"referenceCategory": "OTHER", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:example:example:1.0"}
      ]
    },
    {
      "name": "jwt",
      "versionInfo": "v4.5.1",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/github.com/golang-jwt/jwt@v4.5.1#v4"}
      ]
    },
    {
      "name": "s3",
      "versionInfo": "v1.88.4",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/github.com/aws/aws-sdk-go-v2@v1.88.4?type=module#service/s3/"}
      ]
    },
    {
      "name": "stdlib",
      "versionInfo": "go1.25.3",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/stdlib@1.25.3"}
      ]
    },
    {
      "name": "linux-kernel",
      "versionInfo": "6.12.1",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/linux-kernel@6.12.1"}
      ]
    },
    {
      "name": "no-refs"
    }
  ]
}`

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing temp file: %v", err)
	}
	return path
}

func TestLoad(t *testing.T) {
	path := writeTemp(t, "sbom.json", sampleSBOM)

	doc, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	wantName := "/home/sdk/trunk/src/build/images/amd64-usr/stable-4593.2.4-a1/rootfs-with-sysext-pkgs"
	if doc.Name != wantName {
		t.Errorf("Document.Name = %q, want %q", doc.Name, wantName)
	}

	if len(doc.Ebuilds) != 1 {
		t.Fatalf("got %d ebuild packages, want 1: %+v", len(doc.Ebuilds), doc.Ebuilds)
	}
	got := doc.Ebuilds[0]
	want := Package{Ecosystem: Ebuild, Category: "sys-fs", Name: "fuse", Version: "3.17.0", PURL: "pkg:ebuild/sys-fs/fuse@3.17.0"}
	if got != want {
		t.Errorf("Ebuilds[0] = %+v, want %+v", got, want)
	}
	if got.FullName() != "sys-fs/fuse" {
		t.Errorf("FullName() = %q, want %q", got.FullName(), "sys-fs/fuse")
	}

	wantOSV := []Package{
		{Ecosystem: Golang, Name: "example.com/some-go-module", Version: "v1.2.3", PURL: "pkg:golang/example.com/some-go-module@v1.2.3"},
		{Ecosystem: Cargo, Name: "some-crate", Version: "2.0.0", PURL: "pkg:cargo/some-crate@2.0.0"},
		// Regression: the version is read from versionInfo, not the purl.
		{Ecosystem: Golang, Name: "example.com/versionless", Version: "v1.4.0", PURL: "pkg:golang/example.com/versionless"},
		// Regression: the golang subpath is part of the module path.
		{Ecosystem: Golang, Name: "github.com/golang-jwt/jwt/v4", Version: "v4.5.1", PURL: "pkg:golang/github.com/golang-jwt/jwt@v4.5.1#v4"},
		{Ecosystem: Golang, Name: "github.com/aws/aws-sdk-go-v2/service/s3", Version: "v1.88.4", PURL: "pkg:golang/github.com/aws/aws-sdk-go-v2@v1.88.4?type=module#service/s3/"},
		// Regression: OSV.dev knows stdlib versions without the "go" prefix.
		{Ecosystem: Golang, Name: "stdlib", Version: "1.25.3", PURL: "pkg:golang/stdlib@1.25.3"},
	}
	if len(doc.Modules) != len(wantOSV) {
		t.Fatalf("got %d OSV packages, want %d: %+v", len(doc.Modules), len(wantOSV), doc.Modules)
	}
	for i, w := range wantOSV {
		if doc.Modules[i] != w {
			t.Errorf("Modules[%d] = %+v, want %+v", i, doc.Modules[i], w)
		}
	}

	wantSkipped := map[string]string{
		"devel-internal-pkg": "purl does not name a module that OSV.dev can be queried about",
		// Regression: the relative name is only visible once decoded.
		"encoded-relative-pkg": "purl does not name a module that OSV.dev can be queried about",
		"malformed-ebuild":     "malformed ebuild purl",
		"no-version-golang":    "version is not queryable",
		"other-ref-type":       "no purl",
		"linux-kernel":         "unsupported purl type",
		"no-refs":              "no purl",
	}
	if len(doc.Skipped) != len(wantSkipped) {
		t.Fatalf("got %d skipped packages, want %d: %+v", len(doc.Skipped), len(wantSkipped), doc.Skipped)
	}
	for _, sk := range doc.Skipped {
		if want, ok := wantSkipped[sk.Name]; !ok || sk.Reason != want {
			t.Errorf("skipped %+v, want reason %q", sk, want)
		}
	}
}

func TestLoadRejectsUnusableSBOMs(t *testing.T) {
	tests := map[string]string{
		"empty object":   `{}`,
		"null":           `null`,
		"not SPDX":       `{"bomFormat": "CycloneDX", "packages": [{"name": "x", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:ebuild/a/b@1"}]}]}`,
		"no packages":    `{"spdxVersion": "SPDX-2.3", "packages": []}`,
		"nothing usable": `{"spdxVersion": "SPDX-2.3", "packages": [{"name": "no-refs"}]}`,
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeTemp(t, "sbom.json", content)); err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Error("expected error for missing file, got nil")
	}
}

func TestLoadInvalidJSON(t *testing.T) {
	path := writeTemp(t, "bad.json", "{not json")
	if _, err := Load(path); err == nil {
		t.Error("expected error for invalid JSON, got nil")
	}
}

func TestParseEbuildPurlDecodesNameComponents(t *testing.T) {
	for _, test := range []struct {
		purl, category, name string
		ok                   bool
	}{
		{"pkg:ebuild/%64ev-libs/libsigc%2B%2B@3.0", "dev-libs", "libsigc++", true},
		{"pkg:ebuild/dev-libs/libsigc++@3.0", "dev-libs", "libsigc++", true},
		{"pkg:ebuild/dev%/libsigc++@3.0", "", "", false},
		{"pkg:ebuild/dev-libs/libsigc%@3.0", "", "", false},
	} {
		t.Run(test.purl, func(t *testing.T) {
			category, name, ok := parseEbuildPurl(test.purl)
			if category != test.category || name != test.name || ok != test.ok {
				t.Fatalf("got %q/%q (%v), want %q/%q (%v)", category, name, ok, test.category, test.name, test.ok)
			}
		})
	}
}

func TestOSVVersion(t *testing.T) {
	cases := []struct {
		ecosystem      Ecosystem
		name, in, want string
	}{
		{"golang", "stdlib", "go1.25.3", "1.25.3"},
		// Regression: Syft appends the GOEXPERIMENT suffix of
		// runtime.Version(), which OSV.dev reads as a pre-release of
		// 1.26.10 and so reports vulnerabilities fixed in 1.26.10.
		{"golang", "stdlib", "go1.26.10-X:nodwarf5", "1.26.10"},
		{"golang", "toolchain", "go1.26.10 X:nodwarf5,jsonv2", "1.26.10"},
		{"golang", "example.com/mod", "v1.2.3-X:keep", "v1.2.3-X:keep"},
		{"cargo", "stdlib", "go1.0", "go1.0"},
	}
	for _, c := range cases {
		if got := osvVersion(c.ecosystem, c.name, c.in); got != c.want {
			t.Errorf("osvVersion(%q, %q, %q) = %q, want %q", c.ecosystem, c.name, c.in, got, c.want)
		}
	}
}

// A golang module whose version can't be queried keeps its normalized
// identity, so a diff can tell it is another copy of a queried module.
func TestLoadKeepsIdentityOfUnqueryableModules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(path, []byte(`{"spdxVersion": "SPDX-2.3", "packages": [
		{"name": "runc", "versionInfo": "(devel)", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/opencontainers/runc@(devel)"}]},
		{"name": "etcdctl", "versionInfo": "(devel)", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/go.etcd.io/etcd@(devel)#etcdctl/v3"}]},
		{"name": "fuse", "versionInfo": "3.17.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:ebuild/sys-fs/fuse@3.17.0"}]}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, sk := range doc.Skipped {
		got = append(got, string(sk.Ecosystem)+":"+sk.Module)
	}
	if want := []string{"golang:github.com/opencontainers/runc", "golang:go.etcd.io/etcd/etcdctl/v3"}; !slices.Equal(got, want) {
		t.Errorf("skipped identities = %v, want %v", got, want)
	}
}
