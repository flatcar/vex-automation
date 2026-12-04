package bugzilla

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/flatcar/vex-automation/internal/portage"
)

// Known Gentoo category families keep slash-separated prose out of package matches.
const categoryPattern = `(?:(?:acct|app|cross|dev|games|gnome|gnustep|gui|kde|llvm|lxde|lxqt|mail|mate|media|net|perl|sci|sec|sys|www|x11|xfce)-[a-z0-9+_.-]+|virtual)`

const packageSeparators = `,;/&+|`
const versionQualifier = `before|up\s+to|to|through|prior\s+to|(?:earlier|older)\s+than|from|between|below`

var (
	qualifiedPackageName = regexp.MustCompile(`^` + categoryPattern + `/[a-zA-Z0-9][a-zA-Z0-9+_-]*$`)
	qualifiedMention     = regexp.MustCompile(`\b` + categoryPattern + `/(?:[a-zA-Z0-9][a-zA-Z0-9+_.-]*(?:\{[^}]*\}[a-zA-Z0-9+_.-]*)?|\{)`)
	packageContinuation  = regexp.MustCompile(`(?i)^[()\s]*(?:[` + packageSeparators + `]|and/or\b|and\b|or\b|as\s+well\s+as\b|along\s+with\b|alongside\b|plus\b)\s*(\S+)`)
	precedingConnector   = regexp.MustCompile(`(?i)(?:[` + packageSeparators + `]|\b(?:and/or|and|or|as\s+well\s+as|along\s+with|alongside|plus)\b)[()\s]*$`)
	multiwordConnector   = regexp.MustCompile(`(?i)(^|[()\s])(?:as\s+well\s+as|along\s+with|alongside|plus)([()\s]|$)`)
	parentheticalScope   = regexp.MustCompile(`^\s*(?:\([^()]*\)\s*)+`)
	summaryURL           = regexp.MustCompile("(?i)https?://[^\\s)\\]}>\"'`\u2018\u2019\u201c\u201d]+")
	summaryDelimiter     = regexp.MustCompile(`:(?:\s|$)`)
	slotSuffix           = regexp.MustCompile(`^:(?:[=*]|[a-zA-Z0-9+_.-]+(?:/[a-zA-Z0-9+_.-]+)?[=*]?)`)
	versionLike          = regexp.MustCompile(`^[<>=~]*[0-9]`)
	versionIntroducer    = regexp.MustCompile(`(?i)^(?:` +
		`versions?(?::\s*|\s+)(?:(?:` + versionQualifier + `)\s+)?[<>=~]*\s*v?\s*[0-9]|` +
		`(?:` + versionQualifier + `)\s+(?:versions?\s+)?[<>=~]*\s*v?\s*[0-9]|` +
		`[-\x{2013}\x{2014}]\s*[<>=~]*\s*v?\s*[0-9]|` +
		`[<>=~]*\s*(?:v\s*[0-9]|-?\{\s*[<>=~]*\s*[0-9]|\*)|all\s+versions?\b|onwards?\b)`)
	affectedPackage   = regexp.MustCompile(`(?i)\baffects(?::\s*|\s+)(\S+)`)
	packagePossessive = regexp.MustCompile(`(?i)['\x{2019}]s\b`)
	summaryWrappers   = strings.NewReplacer("[", " ", "]", " ", "'", " ", `"`, " ", "`", " ",
		"\u2018", " ", "\u2019", " ", "\u201c", " ", "\u201d", " ")
)

func summaryPackage(summary string) (string, bool) {
	summary = strings.Map(func(character rune) rune {
		if unicode.IsSpace(character) {
			return ' '
		}
		return character
	}, summary)
	prefix := summary
	if delimiter := summaryDelimiter.FindStringIndex(summary); delimiter != nil {
		prefix = summary[:delimiter[0]]
	}
	name, ok := packagePrefix(strings.TrimSpace(prefix))
	if !ok {
		return "", false
	}
	summary = summaryURL.ReplaceAllString(summary, "")
	summary = packagePossessive.ReplaceAllString(summary, "")
	summary = summaryWrappers.Replace(summary)
	for _, reference := range affectedPackage.FindAllStringSubmatch(summary, -1) {
		fields := packageListFields(reference[1])
		if len(fields) == 0 {
			return "", false
		}
		token := strings.TrimLeft(strings.Trim(fields[0], "().,;:"), "<>=~")
		if !isSamePackageReference(token, name) {
			return "", false
		}
	}
	mentions := qualifiedMention.FindAllStringIndex(summary, -1)
	for _, mention := range mentions {
		token := strings.TrimRight(summary[mention[0]:mention[1]], ".")
		if !isSamePackage(token, name) || !precededBySamePackage(summary[:mention[0]], name) ||
			!continuesWithSamePackage(summary[mention[1]:], name) {
			return "", false
		}
	}
	_, baseName, _ := strings.Cut(name, "/")
	unqualifiedMention := regexp.MustCompile(`(?i)\b(` + regexp.QuoteMeta(baseName) + `(?:-\{[^}]*\}[a-zA-Z0-9+_.-]*|-(?:v?[0-9][a-zA-Z0-9_.-]*)?)?)(?:$|[^a-zA-Z0-9_.-]|\.(?:$|\s))`)
	for _, mention := range unqualifiedMention.FindAllStringSubmatchIndex(summary, -1) {
		start, end := mention[2], mention[3]
		token := strings.TrimRight(summary[start:end], ".")
		suffix := summary[end:]
		if !isSamePackageReference(token, name) || strings.HasPrefix(suffix, "{") ||
			!continuesWithSamePackage(suffix, name) {
			return "", false
		}
		if !inQualifiedMention(start, mentions) && !precededBySamePackage(summary[:start], name) {
			return "", false
		}
	}
	return name, len(mentions) > 0
}

func inQualifiedMention(start int, mentions [][]int) bool {
	for _, mention := range mentions {
		if start >= mention[0] && start < mention[1] {
			return true
		}
	}
	return false
}

func packagePrefix(prefix string) (string, bool) {
	withoutOperator := strings.TrimLeft(prefix, "<>=~")
	fields := packageListFields(withoutOperator)
	if len(fields) == 0 || (len(fields) > 1 && strings.HasSuffix(fields[0], "-")) {
		return "", false
	}
	token := fields[0]
	if len(fields) > 1 {
		token = strings.TrimRight(token, ",;")
	}
	name, ok := parsePackageToken(token)
	withoutSlot, _, _ := strings.Cut(token, ":")
	// A leading operator must qualify a recognized version, not an arbitrary name.
	if !ok || (prefix != withoutOperator && name == withoutSlot) || !prefixReferencesSamePackage(fields[1:], name) {
		return "", false
	}
	return name, true
}

func prefixReferencesSamePackage(fields []string, name string) bool {
	for index, field := range fields {
		if strings.HasSuffix(field, ",") || strings.HasSuffix(field, ";") {
			if index+1 == len(fields) {
				return false
			}
			field = field[:len(field)-1]
		}
		field = versionRemainder(strings.Trim(field, "()"))
		if field == "" {
			continue
		}
		next := strings.TrimLeft(field, packageSeparators)
		if isWordConnector(field) || next == "" {
			if index+1 >= len(fields) {
				return false
			}
			next = fields[index+1]
		}
		token := strings.TrimLeft(strings.Trim(next, "(),;"), "<>=~")
		if !isSamePackageReference(token, name) {
			return false
		}
	}
	return true
}

func continuesWithSamePackage(suffix, name string) bool {
	suffix = slotSuffix.ReplaceAllString(suffix, "")
	if strings.HasPrefix(suffix, "*") {
		return false
	}
	if qualifier := parentheticalScope.FindString(suffix); qualifier != "" &&
		packageContinuation.MatchString(suffix[len(qualifier):]) &&
		!prefixReferencesSamePackage(packageListFields(qualifier), name) {
		return false
	}
	for {
		fields := packageListFields(suffix)
		for len(fields) > 0 {
			if versionIntroducer.MatchString(strings.Join(fields, " ")) || slotSuffix.MatchString(fields[0]) {
				return false
			}
			token := fields[0]
			if versionLike.MatchString(token) {
				token = strings.TrimRight(token, ".:")
			}
			fields[0] = versionRemainder(token)
			if fields[0] != "" {
				if versionLike.MatchString(fields[0]) {
					return false
				}
				break
			}
			fields = fields[1:]
		}
		remainder := strings.Join(fields, " ")
		next := packageContinuation.FindStringSubmatch(remainder)
		if next == nil {
			return true
		}
		token := strings.TrimLeft(strings.Trim(next[1], "().,;:"), "<>=~")
		if isGentooVersion(token) {
			suffix = versionRemainder(next[1]) + remainder[len(next[0]):]
			continue
		}
		return isSamePackageReference(token, name)
	}
}

func precededBySamePackage(prefix, name string) bool {
	prefix = strings.TrimRight(prefix, " \t\r\n<>=~")
	fields := packageListFields(prefix)
	if len(fields) > 0 && isSamePackageReference(fields[len(fields)-1], name) {
		return true
	}
	connector := precedingConnector.FindStringIndex(prefix)
	if connector == nil {
		return true
	}
	fields = packageListFields(prefix[:connector[0]])
	for len(fields) > 0 && isVersionList(fields[len(fields)-1]) {
		fields = fields[:len(fields)-1]
		if len(fields) > 0 && isWordConnector(fields[len(fields)-1]) {
			fields = fields[:len(fields)-1]
		}
	}
	if len(fields) == 0 {
		return false
	}
	token := strings.TrimLeft(strings.Trim(fields[len(fields)-1], "().,;:"), "<>=~")
	return isSamePackageReference(token, name)
}

func isVersionList(token string) bool {
	versions := strings.FieldsFunc(token, func(character rune) bool {
		return strings.ContainsRune(packageSeparators, character)
	})
	for _, version := range versions {
		if versionRemainder(version) != "" {
			return false
		}
	}
	return true
}

func isWordConnector(token string) bool {
	return slices.Contains([]string{"and", "or", "and/or"}, strings.ToLower(token))
}

func packageListFields(text string) []string {
	text = multiwordConnector.ReplaceAllString(text, "${1}and${2}")
	var spaced strings.Builder
	inBraces := false
	for _, character := range text {
		switch character {
		case '{':
			inBraces = true
		case '}':
			inBraces = false
		}
		spaced.WriteRune(character)
		if (character == ',' || character == ';') && !inBraces {
			spaced.WriteByte(' ')
		}
	}
	return strings.FieldsFunc(spaced.String(), func(character rune) bool {
		return unicode.IsSpace(character) || character == '(' || character == ')'
	})
}

func isSamePackageReference(token, name string) bool {
	withoutSlot, _, _ := strings.Cut(token, ":")
	if strings.Contains(withoutSlot, "/") {
		return isSamePackage(token, name)
	}
	category, _, _ := strings.Cut(name, "/")
	other, ok := parsePackageToken(category + "/" + token)
	return ok && strings.EqualFold(other, name)
}

func isSamePackage(token, name string) bool {
	other, ok := parsePackageToken(token)
	return ok && other == name
}

func parsePackageToken(token string) (string, bool) {
	if withoutSlot, slot, found := strings.Cut(token, ":"); found {
		if slotSuffix.FindString(":"+slot) != ":"+slot {
			return "", false
		}
		token = withoutSlot
	}
	if name, versions, found := strings.Cut(token, "-{"); found {
		if !strings.HasSuffix(versions, "}") {
			return "", false
		}
		for _, version := range strings.Split(strings.TrimSuffix(versions, "}"), ",") {
			if !isGentooVersion(version) {
				return "", false
			}
		}
		return name, qualifiedPackageName.MatchString(name)
	}
	for index := range token {
		if token[index] != '-' {
			continue
		}
		suffix := token[index+1:]
		if isGentooVersion(suffix) {
			return token[:index], qualifiedPackageName.MatchString(token[:index])
		}
		if separator := strings.IndexAny(suffix, packageSeparators); separator >= 0 && isGentooVersion(suffix[:separator]) {
			return "", false
		}
	}
	return token, qualifiedPackageName.MatchString(token)
}

func versionRemainder(token string) string {
	version := strings.TrimLeft(token, "<>=~")
	if version == "" || isGentooVersion(version) {
		return ""
	}
	if separator := strings.IndexAny(version, packageSeparators); separator >= 0 && isGentooVersion(version[:separator]) {
		return version[separator:]
	}
	return token
}

func isGentooVersion(version string) bool {
	_, err := portage.Compare(version, version)
	return err == nil
}
