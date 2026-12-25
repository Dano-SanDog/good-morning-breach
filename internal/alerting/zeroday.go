package alerting

import "fmt"

// OrderZeroDays moves zero-day stories to the front and keeps each group in its
// given order. Zero days that name a CVE already shown by an earlier zero day
// are dropped, because that story already links them as related items. It also
// returns the number of zero days kept.
func OrderZeroDays(stories []Story) ([]Story, int) {
	var zero, rest []Story
	seen := make(map[string]struct{})
	for _, story := range stories {
		if !story.ZeroDay {
			rest = append(rest, story)
			continue
		}
		duplicate := false
		for _, cve := range story.CVEs {
			if _, ok := seen[cve]; ok {
				duplicate = true
			}
		}
		if duplicate {
			continue
		}
		for _, cve := range story.CVEs {
			seen[cve] = struct{}{}
		}
		zero = append(zero, story)
	}
	return append(zero, rest...), len(zero)
}

// sectionTitle returns the heading that starts a section before the story at
// index i, or an empty string. Headings appear only when zero days exist.
func sectionTitle(i, zeroDays int) string {
	switch {
	case zeroDays == 0:
		return ""
	case i == 0:
		return fmt.Sprintf("Zero days (%d): exploited before or without a fix", zeroDays)
	case i == zeroDays:
		return "Other stories"
	}
	return ""
}
