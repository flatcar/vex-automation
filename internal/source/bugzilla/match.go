package bugzilla

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/flatcar/vex-automation/internal/portage"
	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/flatcar/vex-automation/internal/vuln"
)

// Recognize Gentoo category families, not arbitrary hyphenated vulnerability prose.
const categoryPattern = `(?:(?:acct|app|cross|dev|games|gnome|gnustep|gui|kde|llvm|lxde|lxqt|mail|mate|media|net|perl|sci|sec|sys|www|x11|xfce)-[a-z0-9+_.-]+|virtual)`

var (
	packageName         = regexp.MustCompile(`^` + categoryPattern + `/[a-zA-Z0-9][a-zA-Z0-9+_.-]*$`)
	packageMention      = regexp.MustCompile(`\b` + categoryPattern + `/(?:[a-zA-Z0-9][a-zA-Z0-9+_.-]*(?:\{[^}]*\}[a-zA-Z0-9+_.-]*)?|\{)`)
	packageContinuation = regexp.MustCompile(`(?i)^[()\s]*(?:[,/&+]|and/or\b|and\b|or\b)\s*(\S+)`)
	summaryURL          = regexp.MustCompile(`https?://\S+`)
	cveAlias            = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// Unresolved identifies a report whose package association cannot be trusted.
type Unresolved struct {
	BugID  int    `json:"bug_id"`
	Reason string `json:"reason"`
}

// Match only establishes package identity. Versions and Gentoo bug resolutions
// never turn a package reference into a vulnerability or remediation verdict.
func (s Snapshot) Match(packages []sbom.Package) ([]vuln.Finding, []Unresolved) {
	installed := map[string][]sbom.Package{}
	for _, pkg := range packages {
		if pkg.Ecosystem == sbom.Ebuild {
			installed[pkg.FullName()] = append(installed[pkg.FullName()], pkg)
		}
	}
	var findings []vuln.Finding
	var unresolved []Unresolved
	for _, bug := range s.Bugs {
		name, ok := summaryPackage(bug.Summary)
		if !ok {
			unresolved = append(unresolved, Unresolved{BugID: bug.ID, Reason: "summary does not identify exactly one package"})
			continue
		}
		var ids []string
		for _, alias := range bug.Alias {
			if cveAlias.MatchString(alias) {
				ids = append(ids, alias)
			}
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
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

func summaryPackage(summary string) (string, bool) {
	prefix, _, _ := strings.Cut(summary, ":")
	fields := strings.Fields(strings.TrimLeft(strings.TrimSpace(prefix), "<>=~"))
	if len(fields) == 0 || (len(fields) > 1 && strings.HasSuffix(fields[0], "-")) {
		return "", false
	}
	name, ok := packageToken(fields[0])
	if !ok || !singlePackagePrefix(fields[1:], name) {
		return "", false
	}
	summary = summaryURL.ReplaceAllString(summary, "")
	mentions := packageMention.FindAllStringIndex(summary, -1)
	for _, mention := range mentions {
		if other, ok := packageToken(strings.TrimRight(summary[mention[0]:mention[1]], ".")); !ok || other != name {
			return "", false
		}
		if next := packageContinuation.FindStringSubmatch(summary[mention[1]:]); next != nil {
			token := strings.TrimLeft(strings.Trim(next[1], "().,;:"), "<>=~")
			if other, ok := packageToken(token); !ok || other != name {
				return "", false
			}
		}
	}
	return name, len(mentions) > 0
}

func singlePackagePrefix(fields []string, name string) bool {
	for i, field := range fields {
		field = strings.Trim(field, "()")
		next := strings.TrimLeft(field, ",&/+")
		wordConnector := slices.Contains([]string{"and", "or", "and/or"}, strings.ToLower(field))
		if separator := strings.IndexAny(field, ",/&+"); separator >= 0 {
			version := strings.TrimLeft(field[:separator], "<>=~")
			if _, err := portage.Compare(version, version); err == nil {
				next = field[separator+1:]
			}
		}
		if next == field && !wordConnector {
			version := strings.TrimLeft(field, "<>=~")
			if version == "" {
				continue
			}
			if _, err := portage.Compare(version, version); err == nil {
				continue
			}
		}
		if wordConnector || next == "" {
			if i+1 >= len(fields) {
				return false
			}
			next = fields[i+1]
		}
		if other, ok := packageToken(strings.TrimLeft(strings.Trim(next, "()"), "<>=~")); !ok || other != name {
			return false
		}
	}
	return true
}

func packageToken(token string) (string, bool) {
	if name, versions, found := strings.Cut(token, "-{"); found {
		if !strings.HasSuffix(versions, "}") {
			return "", false
		}
		for _, version := range strings.Split(strings.TrimSuffix(versions, "}"), ",") {
			if _, err := portage.Compare(version, version); err != nil {
				return "", false
			}
		}
		return name, packageName.MatchString(name)
	}
	for i := range token {
		if token[i] == '-' {
			if _, err := portage.Compare(token[i+1:], token[i+1:]); err == nil {
				return token[:i], packageName.MatchString(token[:i])
			}
			if separator := strings.IndexAny(token[i+1:], ",/&+"); separator >= 0 {
				version := token[i+1:][:separator]
				if _, err := portage.Compare(version, version); err == nil {
					return "", false
				}
			}
		}
	}
	return token, packageName.MatchString(token)
}
