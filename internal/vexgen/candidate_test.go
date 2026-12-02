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
