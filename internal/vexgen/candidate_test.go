package vexgen

import (
	"strings"
	"testing"

	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/flatcar/vex-automation/internal/vuln"
	"github.com/openvex/go-vex/pkg/vex"
)

func TestBuildKeepsEvidenceFromLowerSeverityPackage(t *testing.T) {
	findings := []vuln.Finding{
		{CVE: "CVE-2026-1234", Source: vuln.SourceGLSA, RefID: "202611-01", Status: vuln.StatusAffected,
			Package: sbom.Package{Ecosystem: sbom.Ebuild, Name: "first", PURL: "pkg:ebuild/dev-libs/first@1"}},
		{CVE: "CVE-2026-1234", Source: vuln.SourceBugzilla, RefID: "123", Status: vuln.StatusUnderInvestigation,
			Package:   sbom.Package{Ecosystem: sbom.Ebuild, Name: "second", PURL: "pkg:ebuild/dev-libs/second@1"},
			Candidate: true, Note: "https://bugs.gentoo.org/123: package second; version applicability unverified"},
	}
	document, err := Build(findings, Metadata{ProductID: "pkg:generic/flatcar@1"})
	if err != nil {
		t.Fatal(err)
	}
	statement := document.Statements[0]
	if statement.Status != vex.StatusAffected || !strings.Contains(statement.StatusNotes, "https://bugs.gentoo.org/123") {
		t.Fatalf("lost verdict or supporting evidence: %+v", statement)
	}
	if len(statement.Products[0].Subcomponents) != 1 {
		t.Fatalf("candidate was promoted to affected: %+v", statement)
	}
}

func TestBuildCitesEvaluatedEvidenceWithCandidates(t *testing.T) {
	pkg := sbom.Package{Ecosystem: sbom.Ebuild, Name: "first", PURL: "pkg:ebuild/dev-libs/first@1"}
	for _, lowerSeverity := range []bool{false, true} {
		t.Run(map[bool]string{false: "fixed", true: "lower severity fixed"}[lowerSeverity], func(t *testing.T) {
			findings := []vuln.Finding{
				{CVE: "CVE-2026-1234", Source: vuln.SourceGLSA, RefID: "202611-01", Status: vuln.StatusFixed, Package: pkg},
				{CVE: "CVE-2026-1234", Source: vuln.SourceBugzilla, RefID: "123", Status: vuln.StatusUnderInvestigation,
					Package: pkg, Candidate: true, Note: "https://bugs.gentoo.org/123: unverified"},
			}
			if lowerSeverity {
				findings = append(findings, vuln.Finding{CVE: "CVE-2026-1234", Source: vuln.SourceGLSA,
					RefID: "202611-02", Status: vuln.StatusAffected, Package: sbom.Package{Name: "other", PURL: "pkg:ebuild/dev-libs/other@1"}})
			}
			document, err := Build(findings, Metadata{ProductID: "pkg:generic/flatcar@1"})
			if err != nil {
				t.Fatal(err)
			}
			notes := document.Statements[0].StatusNotes
			for _, evidence := range []string{"Gentoo GLSA 202611-01", pkg.PURL, "fixed", "https://bugs.gentoo.org/123"} {
				if !strings.Contains(notes, evidence) {
					t.Errorf("notes %q omit %q", notes, evidence)
				}
			}
			if !strings.Contains(notes, "(fixed): Gentoo GLSA 202611-01") ||
				!strings.Contains(notes, "(supporting reference): Gentoo Bugzilla 123") ||
				strings.Contains(notes, "(fixed): Gentoo Bugzilla") {
				t.Errorf("notes confuse evaluated and supporting evidence: %q", notes)
			}
		})
	}
}
