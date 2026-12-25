package alerting

import (
	"strings"
	"testing"
	"time"
)

func zeroDayFixture() []Story {
	return []Story{
		{Title: "Regular high", URL: "https://example.org/r", Risk: "High"},
		{Title: "KEV entry", URL: "https://example.org/k", Risk: "High", ZeroDay: true, CVEs: []string{"CVE-2026-1111"}},
		{Title: "Chrome in the wild", URL: "https://example.org/c", Risk: "High", ZeroDay: true, CVEs: []string{"CVE-2026-1111"}},
		{Title: "Other zero day", URL: "https://example.org/o", Risk: "High", ZeroDay: true, CVEs: []string{"CVE-2026-2222"}},
	}
}

func TestOrderZeroDaysDedupesByCVEAndLeadsWithZeroDays(t *testing.T) {
	ordered, count := OrderZeroDays(zeroDayFixture())
	if count != 2 || len(ordered) != 3 {
		t.Fatalf("count=%d len=%d", count, len(ordered))
	}
	if ordered[0].Title != "KEV entry" || ordered[1].Title != "Other zero day" || ordered[2].Title != "Regular high" {
		t.Fatalf("order: %v", ordered)
	}
}

func TestRenderShowsZeroDaySection(t *testing.T) {
	settings := Settings{TimeZone: "UTC", MinimumRisk: "Medium"}
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	message, err := Render(zeroDayFixture(), settings, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{message.Text, message.HTML} {
		if !strings.Contains(body, "Zero days (2)") || !strings.Contains(body, "Other stories") {
			t.Fatalf("missing sections: %s", body)
		}
		if strings.Index(body, "KEV entry") > strings.Index(body, "Regular high") || strings.Contains(body, "Chrome in the wild") {
			t.Fatal("zero days not first or CVE duplicate shown")
		}
	}
	slack, err := RenderSlack(zeroDayFixture(), settings, now)
	if err != nil || !strings.Contains(slack, "Zero days (2)") {
		t.Fatalf("slack: %v %s", err, slack)
	}
	plain, _ := Render([]Story{{Title: "x", URL: "https://example.org/x", Risk: "High"}}, settings, now)
	if strings.Contains(plain.Text, "Zero days") {
		t.Fatal("zero-day section shown without zero days")
	}
}
