package bugzilla

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"

	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/flatcar/vex-automation/internal/vuln"
)

var cveAlias = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// Unresolved identifies a report whose package association cannot be trusted.
type Unresolved struct {
	BugID  int    `json:"bug_id"`
	Reason string `json:"reason"`
}

// Match only establishes package identity. Versions and Gentoo bug resolutions
// never turn a package reference into a vulnerability or remediation verdict.
func (s Snapshot) Match(packages []sbom.Package) ([]vuln.Finding, []Unresolved) {
	reports := make(map[int]Bug, len(s.Bugs))
	for _, bug := range s.Bugs {
		reports[bug.ID] = bug
	}
	installed := map[string][]sbom.Package{}
	for _, pkg := range packages {
		if pkg.Ecosystem == sbom.Ebuild {
			installed[pkg.FullName()] = append(installed[pkg.FullName()], pkg)
		}
	}
	var findings []vuln.Finding
	var unresolved []Unresolved
	aliases := map[int][]string{}
	for _, bug := range s.Bugs {
		name, ok := summaryPackage(bug.Summary)
		if !ok {
			unresolved = append(unresolved, Unresolved{BugID: bug.ID, Reason: "summary does not identify exactly one package"})
			continue
		}
		if len(installed[name]) == 0 {
			continue
		}
		ids := reportCVEAliases(bug, name, reports, aliases)
		if len(ids) == 0 {
			ids = []string{"GENTOO-BUG-" + strconv.Itoa(bug.ID)}
		}
		for _, pkg := range installed[name] {
			for _, id := range ids {
				findings = append(findings, vuln.Finding{
					CVE: id, Source: vuln.SourceBugzilla, RefID: strconv.Itoa(bug.ID), Package: pkg,
					Status: vuln.StatusUnderInvestigation, Candidate: true,
					Note: fmt.Sprintf("%s/%d: Gentoo security report for %s; version applicability is unverified", s.BaseURL, bug.ID, pkg.FullName()),
				})
			}
		}
	}
	vuln.Sort(findings)
	slices.SortFunc(unresolved, func(a, b Unresolved) int { return a.BugID - b.BugID })
	return findings, unresolved
}

func reportCVEAliases(bug Bug, name string, reports map[int]Bug, aliases map[int][]string) []string {
	seen := map[int]bool{}
	var path []int
	var ids []string
	for !seen[bug.ID] {
		if cached, exists := aliases[bug.ID]; exists {
			ids = cached
			break
		}
		seen[bug.ID] = true
		path = append(path, bug.ID)
		for _, alias := range bug.Alias {
			if cveAlias.MatchString(alias) {
				ids = append(ids, alias)
			}
		}
		if len(ids) > 0 || bug.DuplicateOf == nil {
			break
		}
		target, exists := reports[*bug.DuplicateOf]
		if !exists {
			break
		}
		if other, ok := summaryPackage(target.Summary); !ok || other != name {
			break
		}
		bug = target
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range path {
		aliases[id] = ids
	}
	return ids
}
