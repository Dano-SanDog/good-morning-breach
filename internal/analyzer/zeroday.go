package analyzer

import "sort"

// zeroDayCues are headline phrases that report a vulnerability exploited before
// or without a fix. They are matched on word boundaries by the local analyzer.
var zeroDayCues = []string{
	"zero-day", "zero day", "zeroday", "0-day", "0day",
	"exploited in the wild", "exists in the wild", "exist in the wild", "exploit exists in the wild", "exploits exist in the wild",
	"exploitation in the wild", "in-the-wild exploitation", "in-the-wild exploit",
	"actively exploited", "active exploitation", "under active attack",
	"being exploited", "exploitation detected", "exploited as a zero-day",
}

// zeroDayFormats are source formats that report only exploited vulnerabilities
// (for example the CISA KEV catalog, or items a collector kept because the
// source flagged exploitation), so every story they report is a zero-day
// candidate.
var zeroDayFormats = map[string]bool{
	"cisa_kev_json": true,
}

// IsZeroDay reports whether a story is a zero-day: a source that only lists
// exploited vulnerabilities reported it, or its headline names exploitation in
// the wild or a zero-day without negating it.
func IsZeroDay(title string, sourceFormats []string) bool {
	for _, format := range sourceFormats {
		if zeroDayFormats[format] {
			return true
		}
	}
	normalized := normalizePhrase(title)
	if containsAnyPhrase(normalized, negatedExploitation) {
		return false
	}
	return containsAnyPhrase(normalized, zeroDayCues)
}

// applyZeroDay flags a zero-day and raises its risk to at least High, so a
// zero-day is never hidden by a default minimum risk of Medium.
func applyZeroDay(result *Result, input Input) {
	if !input.ZeroDayHint && !IsZeroDay(input.Title, input.SourceFormats) {
		return
	}
	result.ZeroDay = true
	if riskRank(result.Risk) > riskRank(RiskHigh) {
		result.Risk = RiskHigh
	}
	if !hasCategory(result.Categories, "exploited-vulnerability") {
		result.Categories = append(result.Categories, "exploited-vulnerability")
		sort.Strings(result.Categories)
	}
}
