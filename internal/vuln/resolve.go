package vuln

import (
	"slices"

	"github.com/flatcar/vex-automation/internal/sbom"
)

// Resolve attaches package-only candidates to evaluated findings for the exact
// same vulnerability and installed package. Uncovered candidates stay uncertain.
func Resolve(findings []Finding) []Finding {
	type findingIdentity struct {
		vulnerabilityID  string
		installedPackage sbom.Package
	}
	evaluated := map[findingIdentity]bool{}
	supportingEvidence := map[findingIdentity][]Reference{}
	for _, finding := range findings {
		identity := findingIdentity{finding.CVE, finding.Package}
		if finding.Candidate {
			supportingEvidence[identity] = append(supportingEvidence[identity], ReferencesOf(finding)...)
		} else {
			evaluated[identity] = true
		}
	}
	result := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		identity := findingIdentity{finding.CVE, finding.Package}
		if finding.Candidate && evaluated[identity] {
			continue
		}
		if !finding.Candidate && len(supportingEvidence[identity]) > 0 {
			finding.References = slices.Concat(finding.References, supportingEvidence[identity])
		}
		result = append(result, finding)
	}
	return result
}

// ReferencesOf returns the primary origin together with supporting evidence.
func ReferencesOf(finding Finding) []Reference {
	return append([]Reference{{Source: finding.Source, RefID: finding.RefID, Note: finding.Note}}, finding.References...)
}
