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

var (
	cveAlias       = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	cveScope       = regexp.MustCompile(`\bcve-[0-9]{4}-[0-9]{4,}\s+in\b`)
	packageName    = regexp.MustCompile(`^(?:[a-z0-9]+-[a-z0-9+_.-]+|virtual)/[a-zA-Z0-9][a-zA-Z0-9+_-]*$`)
	titleDelimiter = regexp.MustCompile(`:\s+|:$`)
	slotSuffix     = regexp.MustCompile(`^[a-zA-Z0-9+_.-]+(?:/[a-zA-Z0-9+_.-]+)?[=*]?$|^[=*]$`)
	packageMention = regexp.MustCompile(`\b(?:[a-z0-9]+-[a-z0-9+_.-]+|virtual)/[a-zA-Z0-9][a-zA-Z0-9+_-]*`)
)

// Unresolved identifies a report outside the supported title format.
type Unresolved struct {
	BugID  int
	Reason string
}

// Matcher prepares report identities once for all release inventories.
type Matcher struct {
	reportURLPrefix string
	reports         []report
	Unresolved      []Unresolved
}

type report struct {
	bug     Bug
	name    string
	aliases []string
}

// Prepare accepts one qualified package in the title prefix. It does not
// interpret further package associations or version applicability in prose.
func (s Snapshot) Prepare() Matcher {
	baseURL := strings.TrimRight(s.BaseURL, "/")
	matcher := Matcher{reportURLPrefix: baseURL + "/show_bug.cgi?id="}
	if baseURL == DefaultBaseURL {
		matcher.reportURLPrefix = baseURL + "/"
	}
	reports := map[int]report{}
	for _, bug := range s.Bugs {
		name, reason := summaryPackage(bug.Summary)
		if reason != "" {
			matcher.Unresolved = append(matcher.Unresolved, Unresolved{bug.ID, reason})
		}
		reports[bug.ID] = report{bug: bug, name: name}
	}
	aliases := map[int][]string{}
	for _, bug := range s.Bugs {
		prepared := reports[bug.ID]
		if prepared.name != "" {
			prepared.aliases = reportAliases(prepared, reports, aliases)
			matcher.reports = append(matcher.reports, prepared)
		}
	}
	return matcher
}

// Match associates exact ebuild identities, retaining all installed versions.
// Bug state and title versions never establish a vulnerability or a fix.
func (m Matcher) Match(packages []sbom.Package) []vuln.Finding {
	installed := sbom.EbuildsByName(packages)
	var findings []vuln.Finding
	for _, report := range m.reports {
		ids := report.aliases
		if len(ids) == 0 {
			ids = []string{"GENTOO-BUG-" + strconv.Itoa(report.bug.ID)}
		}
		for _, pkg := range installed[report.name] {
			for _, id := range ids {
				findings = append(findings, vuln.Finding{
					CVE: id, Source: vuln.SourceBugzilla, RefID: strconv.Itoa(report.bug.ID), Package: pkg,
					Status: vuln.StatusUnderInvestigation, Candidate: true,
					Note: fmt.Sprintf("%s%d: Gentoo security report for %s; version applicability is unverified", m.reportURLPrefix, report.bug.ID, report.name),
				})
			}
		}
	}
	vuln.Sort(findings)
	return findings
}

func reportAliases(start report, reports map[int]report, cache map[int][]string) []string {
	current := start
	seen := map[int]bool{}
	var path []int
	var ids []string
	for current.name == start.name && !seen[current.bug.ID] {
		if cached, exists := cache[current.bug.ID]; exists {
			ids = cached
			break
		}
		seen[current.bug.ID] = true
		path = append(path, current.bug.ID)
		for _, alias := range current.bug.Alias {
			if cveAlias.MatchString(alias) {
				ids = append(ids, alias)
			}
		}
		if len(ids) > 0 || current.bug.DuplicateOf == nil {
			break
		}
		target, exists := reports[*current.bug.DuplicateOf]
		if !exists {
			break
		}
		current = target
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range path {
		cache[id] = ids
	}
	return ids
}

func summaryPackage(summary string) (string, string) {
	delimiter := titleDelimiter.FindStringIndex(summary)
	if delimiter == nil {
		return "", "expected a qualified package followed by colon and whitespace"
	}
	prefix := strings.TrimSpace(summary[:delimiter[0]])
	token := strings.TrimLeft(prefix, "<>=~")
	if strings.ContainsAny(token, " \t\r\n") {
		return "", "multiple or unsupported package tokens in the prefix"
	}
	if name, slot, found := strings.Cut(token, ":"); found {
		if !slotSuffix.MatchString(slot) {
			return "", "unsupported slot suffix"
		}
		token = name
	}
	name := token
	if before, versions, found := strings.Cut(token, "-{"); found {
		if !strings.HasSuffix(versions, "}") {
			return "", "unsupported version list"
		}
		name = before
		for _, version := range strings.Split(strings.TrimSuffix(versions, "}"), ",") {
			if !portage.Valid(version) {
				return "", "unsupported version list"
			}
		}
	} else {
		for index := range token {
			if token[index] == '-' {
				version := token[index+1:]
				if portage.Valid(version) {
					name = token[:index]
					break
				}
			}
		}
	}
	if !packageName.MatchString(name) || (prefix != strings.TrimLeft(prefix, "<>=~") && name == token) {
		return "", "unsupported package identity or version"
	}
	description := strings.ToLower(summary[delimiter[1]:])
	_, baseName, _ := strings.Cut(name, "/")
	baseName = strings.ToLower(baseName)
	if packageMention.MatchString(description) || strings.Contains(description, "://") || cveScope.MatchString(description) {
		return "", "additional package, link or CVE scope requires review"
	}
	// Scope assertions in prose need per-package CVE associations, not heuristics.
	for _, word := range strings.FieldsFunc(description, func(character rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789+_-", character)
	}) {
		if word == "affects" || word == baseName || strings.HasPrefix(word, baseName+"-") {
			return "", "additional package or scope text requires review"
		}
	}
	return name, ""
}
