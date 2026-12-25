package alerting

import (
	"context"
	"fmt"
)

// candidateLimit bounds how many eligible stories the store returns before the
// alert deduplicates and limits them.
const candidateLimit = 500

type omittedKey struct{}

// withOmitted tells the channels how many eligible stories did not fit.
func withOmitted(ctx context.Context, omitted int) context.Context {
	return context.WithValue(ctx, omittedKey{}, omitted)
}

func omittedFrom(ctx context.Context) int {
	omitted, _ := ctx.Value(omittedKey{}).(int)
	return omitted
}

func omittedNote(omitted int) string {
	switch {
	case omitted <= 0:
		return ""
	case omitted == 1:
		return "1 more matching story was not shown."
	}
	return fmt.Sprintf("%d more matching stories were not shown.", omitted)
}

// SelectStories orders and deduplicates candidates before applying the limit,
// so a duplicate zero day never takes a slot from another story. Zero days stay
// first. It returns the stories to show and how many were left out by the limit.
func SelectStories(candidates []Story, limit int) ([]Story, int) {
	ordered, _ := OrderZeroDays(candidates)
	if limit > 0 && len(ordered) > limit {
		return ordered[:limit], len(ordered) - limit
	}
	return ordered, 0
}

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
