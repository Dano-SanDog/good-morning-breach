package contentrights

import (
	"regexp"
	"strings"
)

var versionedProduct = regexp.MustCompile(`^(?:CVE-[0-9]{4}-[0-9]{4,19}: )?([A-Za-z][A-Za-z0-9_.+-]*(?: [A-Za-z][A-Za-z0-9_.+-]*){0,3}) [vV]?[0-9]+(?:\.[0-9]+)+(?:[[:space:][:punct:]]|$)`)

// productLabel only recognizes a product followed by a dotted version in a
// vulnerability headline. Unrecognized or ambiguous titles stay unchanged.
func productLabel(title string) string {
	lower := strings.ToLower(title)
	if !strings.Contains(lower, "vulnerability") && !strings.Contains(lower, "vulnerabilities") {
		return ""
	}
	for _, negation := range []string{"not affected", "not vulnerable", "unaffected", "not a vulnerability", "does not affect"} {
		if strings.Contains(lower, negation) {
			return ""
		}
	}
	match := versionedProduct.FindStringSubmatch(title)
	if len(match) != 2 {
		return ""
	}
	for _, word := range strings.Fields(strings.ToLower(match[1])) {
		switch word {
		case "a", "an", "the", "vulnerability", "vulnerabilities", "in", "of", "for", "multiple",
			"before", "after", "below", "prior", "through", "up", "to", "version", "versions":
			return ""
		}
	}
	return match[1]
}
