package analyzer

import "testing"

func TestIsZeroDay(t *testing.T) {
	cases := []struct {
		name    string
		title   string
		formats []string
		want    bool
	}{
		{"zero-day cue", "Chrome zero-day CVE-2026-1111 patched", nil, true},
		{"0-day cue", "Apple fixes 0-day used in attacks", nil, true},
		{"in the wild", "Google is aware an exploit exists in the wild", nil, true},
		{"actively exploited", "Router flaw actively exploited", nil, true},
		{"kev source", "CVE-2026-2222: Vendor product flaw", []string{"cisa_kev_json"}, true},
		{"negated", "No evidence of exploitation for the new flaw; not been exploited", nil, false},
		{"ordinary", "Vendor releases patch for a security flaw", []string{"nvd_json"}, false},
		{"zero as part of word", "Hero day sale announced", nil, false},
	}
	for _, c := range cases {
		if got := IsZeroDay(c.title, c.formats); got != c.want {
			t.Errorf("%s: IsZeroDay = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAnalyzeStoryFlagsZeroDayWithHighRisk(t *testing.T) {
	result := AnalyzeStory(newTestIndex(t), Input{Title: "Vendor patches zero-day exploited in the wild"})
	if !result.ZeroDay || riskRank(result.Risk) > riskRank(RiskHigh) {
		t.Fatalf("zero-day=%v risk=%s", result.ZeroDay, result.Risk)
	}
	if !hasCategory(result.Categories, "exploited-vulnerability") {
		t.Fatalf("categories %v lack exploited-vulnerability", result.Categories)
	}
	if AnalyzeStory(newTestIndex(t), Input{Title: "Agency publishes its annual report"}).ZeroDay {
		t.Fatal("ordinary story flagged as zero-day")
	}
}

func TestZeroDayHintPromotesRiskAndCategory(t *testing.T) {
	result := AnalyzeStory(newTestIndex(t), Input{Title: "Stable Channel Update for Desktop", ZeroDayHint: true})
	if !result.ZeroDay || riskRank(result.Risk) > riskRank(RiskHigh) || !hasCategory(result.Categories, "exploited-vulnerability") {
		t.Fatalf("hint not applied: zero-day=%v risk=%s categories=%v", result.ZeroDay, result.Risk, result.Categories)
	}
}
