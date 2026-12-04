package vuln

import "github.com/flatcar/vex-automation/internal/sbom"

// Resolve attaches package-only candidates to evaluated findings for the exact
// same vulnerability and installed package. Uncovered candidates stay uncertain.
func Resolve(findings []Finding) []Finding {
	type key struct {
		id  string
		pkg sbom.Package
	}
	evaluated := map[key]bool{}
	candidates := map[key][]Reference{}
	for _, finding := range findings {
		k := key{finding.CVE, finding.Package}
		if finding.Candidate {
			candidates[k] = append(candidates[k], ReferencesOf(finding)...)
		} else {
			evaluated[k] = true
		}
	}
	result := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		k := key{finding.CVE, finding.Package}
		if finding.Candidate && evaluated[k] {
			continue
		}
		if !finding.Candidate && len(candidates[k]) > 0 {
			finding.References = append(append([]Reference{}, finding.References...), candidates[k]...)
		}
		result = append(result, finding)
	}
	return result
}

// ReferencesOf returns the primary origin together with supporting evidence.
func ReferencesOf(finding Finding) []Reference {
	return append([]Reference{{Source: finding.Source, RefID: finding.RefID, Note: finding.Note}}, finding.References...)
}
