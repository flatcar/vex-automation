package bugzilla

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/flatcar/vex-automation/internal/portage"
	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/flatcar/vex-automation/internal/vuln"
)

// Recognize Gentoo category families, not arbitrary hyphenated vulnerability prose.
const categoryPattern = `(?:(?:acct|app|cross|dev|games|gnome|gnustep|gui|kde|llvm|lxde|lxqt|mail|mate|media|net|perl|sci|sec|sys|www|x11|xfce)-[a-z0-9+_.-]+|virtual)`

const packageSeparators = `,/&+|`

var (
	packageName         = regexp.MustCompile(`^` + categoryPattern + `/[a-zA-Z0-9][a-zA-Z0-9+_.-]*$`)
	packageMention      = regexp.MustCompile(`\b` + categoryPattern + `/(?:[a-zA-Z0-9][a-zA-Z0-9+_.-]*(?:\{[^}]*\}[a-zA-Z0-9+_.-]*)?|\{)`)
	packageContinuation = regexp.MustCompile(`(?i)^[()\s]*(?:[` + packageSeparators + `]|and/or\b|and\b|or\b)\s*(\S+)`)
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
	for _, bug := range s.Bugs {
		name, ok := summaryPackage(bug.Summary)
		if !ok {
			unresolved = append(unresolved, Unresolved{BugID: bug.ID, Reason: "summary does not identify exactly one package"})
			continue
		}
		ids := reportCVEAliases(bug, name, reports)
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

func reportCVEAliases(bug Bug, name string, reports map[int]Bug) []string {
	seen := map[int]bool{}
	for !seen[bug.ID] {
		seen[bug.ID] = true
		var ids []string
		for _, alias := range bug.Alias {
			if cveAlias.MatchString(alias) {
				ids = append(ids, alias)
			}
		}
		if len(ids) > 0 || bug.DuplicateOf == nil {
			return ids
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
	return nil
}

func summaryPackage(summary string) (string, bool) {
	prefix, _, _ := strings.Cut(summary, ":")
	prefix = strings.TrimSpace(prefix)
	withoutOperator := strings.TrimLeft(prefix, "<>=~")
	fields := strings.Fields(withoutOperator)
	if len(fields) == 0 || (len(fields) > 1 && strings.HasSuffix(fields[0], "-")) {
		return "", false
	}
	name, ok := packageToken(fields[0])
	if !ok || (prefix != withoutOperator && name == fields[0]) || !singlePackagePrefix(fields[1:], name) {
		return "", false
	}
	summary = summaryURL.ReplaceAllString(summary, "")
	mentions := packageMention.FindAllStringIndex(summary, -1)
	for _, mention := range mentions {
		if other, ok := packageToken(strings.TrimRight(summary[mention[0]:mention[1]], ".")); !ok || other != name {
			return "", false
		}
		if !samePackageContinuation(summary[mention[1]:], name) {
			return "", false
		}
	}
	return name, len(mentions) > 0
}

func samePackageContinuation(suffix, name string) bool {
	fields := strings.FieldsFunc(suffix, func(r rune) bool {
		return unicode.IsSpace(r) || r == '(' || r == ')'
	})
	for len(fields) > 0 {
		fields[0] = versionRemainder(fields[0])
		if fields[0] != "" {
			break
		}
		fields = fields[1:]
	}
	next := packageContinuation.FindStringSubmatch(strings.Join(fields, " "))
	if next == nil {
		return true
	}
	token := strings.TrimLeft(strings.Trim(next[1], "().,;:"), "<>=~")
	other, ok := packageToken(token)
	return ok && other == name
}

func singlePackagePrefix(fields []string, name string) bool {
	for i, field := range fields {
		field = versionRemainder(strings.Trim(field, "()"))
		if field == "" {
			continue
		}
		next := strings.TrimLeft(field, packageSeparators)
		wordConnector := slices.Contains([]string{"and", "or", "and/or"}, strings.ToLower(field))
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

func versionRemainder(token string) string {
	version := strings.TrimLeft(token, "<>=~")
	if version == "" {
		return ""
	}
	if _, err := portage.Compare(version, version); err == nil {
		return ""
	}
	if separator := strings.IndexAny(version, packageSeparators); separator >= 0 {
		if _, err := portage.Compare(version[:separator], version[:separator]); err == nil {
			return version[separator:]
		}
	}
	return token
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
			if separator := strings.IndexAny(token[i+1:], packageSeparators); separator >= 0 {
				version := token[i+1:][:separator]
				if _, err := portage.Compare(version, version); err == nil {
					return "", false
				}
			}
		}
	}
	return token, packageName.MatchString(token)
}
