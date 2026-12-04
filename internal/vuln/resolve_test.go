package vuln

import (
	"slices"
	"testing"

	"github.com/flatcar/vex-automation/internal/sbom"
)

func TestResolveKeepsEvaluatedStatusAndCandidateEvidence(t *testing.T) {
	pkg := sbom.Package{Ecosystem: sbom.Ebuild, Category: "dev-libs", Name: "openssl", Version: "3.5.9", PURL: "pkg:ebuild/dev-libs/openssl@3.5.9"}
	fixed := Finding{CVE: "CVE-2026-1234", Package: pkg, Source: SourceGLSA, RefID: "202611-01", Status: StatusFixed}
	candidate := Finding{CVE: fixed.CVE, Package: pkg, Source: SourceBugzilla, RefID: "123", Status: StatusUnderInvestigation, Candidate: true, Note: "package reference"}
	differentVersion := candidate
	differentVersion.Package.Version = "3.5.8"
	differentVersion.Package.PURL = "pkg:ebuild/dev-libs/openssl@3.5.8"
	input := []Finding{candidate, differentVersion, fixed}
	resolved := Resolve(input)
	if len(resolved) != 2 {
		t.Fatalf("got %+v", resolved)
	}
	foundFixed, foundCandidate := false, false
	for _, finding := range resolved {
		if finding.Candidate {
			foundCandidate = finding.Package == differentVersion.Package && finding.Status == StatusUnderInvestigation
		} else {
			foundFixed = finding.Status == StatusFixed && slices.Contains(ReferencesOf(finding), Reference{Source: SourceBugzilla, RefID: "123", Note: "package reference"})
		}
	}
	if !foundFixed || !foundCandidate || len(input[2].References) != 0 {
		t.Fatalf("resolution lost evidence, status or input isolation: %+v", resolved)
	}
}
