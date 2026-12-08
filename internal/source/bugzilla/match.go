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

const (
	qualifiedPackagePattern = `[A-Za-z0-9_][A-Za-z0-9+_.-]*/[A-Za-z0-9_][A-Za-z0-9+_-]*`
	maxDuplicateReports     = 32
)

var (
	cveAlias        = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	cveScope        = regexp.MustCompile(`\bcve-[0-9]{4}-[0-9]{4,}\W+(?:is\W+)?(?:only\W+)?(?:in|for)\b`)
	packageName     = regexp.MustCompile(`^` + qualifiedPackagePattern + `$`)
	titleDelimiter  = regexp.MustCompile(`:\s+|:$`)
	slotSuffix      = regexp.MustCompile(`^[a-zA-Z0-9+_.-]+(?:/[a-zA-Z0-9+_.-]+)?[=*]?$|^[=*]$`)
	packageMention  = regexp.MustCompile(`\b` + qualifiedPackagePattern)
	descriptionWord = regexp.MustCompile(`[a-z0-9+_-]+`)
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
	bug              Bug
	packageName      string
	vulnerabilityIDs []string
}

// Prepare accepts one qualified package in the title prefix. It does not
// interpret further package associations or version applicability in prose.
func (snapshot Snapshot) Prepare() Matcher {
	baseURL := strings.TrimRight(snapshot.BaseURL, "/")
	matcher := Matcher{reportURLPrefix: baseURL + "/show_bug.cgi?id="}
	if baseURL == DefaultBaseURL {
		matcher.reportURLPrefix = baseURL + "/"
	}
	// Resolve every title before following duplicates: targets can appear later.
	reportsByID := map[int]report{}
	for _, bug := range snapshot.Bugs {
		qualifiedName, reason := packageFromSummary(bug.Summary)
		if reason != "" {
			matcher.Unresolved = append(matcher.Unresolved, Unresolved{bug.ID, reason})
		}
		prepared := report{
			bug:         bug,
			packageName: qualifiedName,
		}
		// Duplicate chains reuse these normalized aliases instead of parsing again.
		for _, alias := range bug.Alias {
			if cveAlias.MatchString(alias) {
				prepared.vulnerabilityIDs = append(prepared.vulnerabilityIDs, alias)
			}
		}
		slices.Sort(prepared.vulnerabilityIDs)
		prepared.vulnerabilityIDs = slices.Compact(prepared.vulnerabilityIDs)
		reportsByID[bug.ID] = prepared
	}

	for _, bug := range snapshot.Bugs {
		prepared := reportsByID[bug.ID]
		if prepared.packageName == "" {
			continue
		}
		prepared.vulnerabilityIDs = reportCVEs(prepared, reportsByID)
		if len(prepared.vulnerabilityIDs) == 0 {
			prepared.vulnerabilityIDs = []string{"GENTOO-BUG-" + strconv.Itoa(bug.ID)}
		}
		matcher.reports = append(matcher.reports, prepared)
	}
	return matcher
}

// Match associates exact ebuild identities, retaining all installed versions.
// Bug state and title versions never establish a vulnerability or a fix.
func (matcher Matcher) Match(packages []sbom.Package) []vuln.Finding {
	installedByName := sbom.EbuildsByName(packages)
	var findings []vuln.Finding
	for _, report := range matcher.reports {
		matchingPackages := installedByName[report.packageName]
		if len(matchingPackages) == 0 {
			continue
		}
		referenceID := strconv.Itoa(report.bug.ID)
		note := fmt.Sprintf(
			"%s%d: Gentoo security report for %s; version applicability is unverified",
			matcher.reportURLPrefix, report.bug.ID, report.packageName,
		)
		for _, pkg := range matchingPackages {
			for _, id := range report.vulnerabilityIDs {
				findings = append(findings, vuln.Finding{
					CVE:       id,
					Source:    vuln.SourceBugzilla,
					RefID:     referenceID,
					Package:   pkg,
					Status:    vuln.StatusUnderInvestigation,
					Candidate: true,
					Note:      note,
				})
			}
		}
	}
	vuln.Sort(findings)
	return findings
}

// Direct aliases stand on their own. Inherited aliases need a complete,
// same-package chain, even after the first CVE-bearing target is found.
// Bound each walk so long chains cannot make preparation quadratic.
func reportCVEs(start report, reportsByID map[int]report) []string {
	if len(start.vulnerabilityIDs) > 0 {
		return start.vulnerabilityIDs
	}
	current := start
	var cves []string
	for range maxDuplicateReports {
		currentCVEs := current.vulnerabilityIDs
		if len(currentCVEs) > 0 {
			if len(cves) > 0 && !slices.Equal(cves, currentCVEs) {
				return nil
			}
			cves = currentCVEs
		}
		if current.bug.DuplicateOf == nil {
			return cves
		}
		target, exists := reportsByID[*current.bug.DuplicateOf]
		if !exists || target.packageName != start.packageName {
			return nil
		}
		current = target
	}
	return nil
}

func packageFromSummary(summary string) (string, string) {
	delimiter := titleDelimiter.FindStringIndex(summary)
	if delimiter == nil {
		return "", "expected a qualified package followed by colon and whitespace"
	}
	prefix := strings.TrimSpace(summary[:delimiter[0]])
	qualifiedName, reason := packageFromPrefix(prefix)
	if reason != "" {
		return "", reason
	}
	description := summary[delimiter[1]:]
	if reason := ambiguousScopeReason(description, qualifiedName); reason != "" {
		return "", reason
	}
	return qualifiedName, ""
}

// Gentoo atoms may include an operator, a version list and a slot, for example
// <dev-libs/openssl-{3.5.10,4.1.1}:0/3. None of these establish applicability.
func packageFromPrefix(prefix string) (string, string) {
	packageToken := strings.TrimLeft(prefix, "<>=~")
	hasVersionOperator := packageToken != prefix
	if strings.ContainsAny(packageToken, " \t\r\n") {
		return "", "multiple or unsupported package tokens in the prefix"
	}
	if name, slot, found := strings.Cut(packageToken, ":"); found {
		if !slotSuffix.MatchString(slot) {
			return "", "unsupported slot suffix"
		}
		packageToken = name
	}
	qualifiedName := packageToken
	if name, versions, found := strings.Cut(packageToken, "-{"); found {
		if !strings.HasSuffix(versions, "}") {
			return "", "unsupported version list"
		}
		qualifiedName = name
		for _, version := range strings.Split(strings.TrimSuffix(versions, "}"), ",") {
			if !portage.Valid(version) {
				return "", "unsupported version list"
			}
		}
	} else {
		// Hyphens also occur in package names; only Portage-valid suffixes are versions.
		for index := range packageToken {
			if packageToken[index] == '-' {
				version := packageToken[index+1:]
				if portage.Valid(version) {
					qualifiedName = packageToken[:index]
					break
				}
			}
		}
	}
	hasVersion := qualifiedName != packageToken
	if !packageName.MatchString(qualifiedName) || (hasVersionOperator && !hasVersion) {
		return "", "unsupported package identity or version"
	}
	return qualifiedName, ""
}

func ambiguousScopeReason(description, qualifiedName string) string {
	description = strings.ToLower(description)
	_, baseName, _ := strings.Cut(qualifiedName, "/")
	baseName = strings.ToLower(baseName)
	if packageMention.MatchString(description) || strings.Contains(description, "://") || cveScope.MatchString(description) {
		return "additional package, link or CVE scope requires review"
	}
	// Scope assertions in prose need per-package CVE associations, not heuristics.
	// A slash separates names such as openssl/libressl; hyphens remain part of a name.
	for _, word := range descriptionWord.FindAllString(description, -1) {
		if word == "affects" || word == baseName || strings.HasPrefix(word, baseName+"-") {
			return "additional package or scope text requires review"
		}
	}
	return ""
}
