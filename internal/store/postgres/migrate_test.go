package postgres

import (
	"strings"
	"testing"
)

func TestMigrationVersionsAreStrictlyIncreasing(t *testing.T) {
	previous := 0
	for _, m := range migrations {
		if m.version <= previous {
			t.Fatalf("migration version %d does not follow %d", m.version, previous)
		}
		previous = m.version
		if strings.TrimSpace(m.sql) == "" {
			t.Fatalf("migration %d is empty", m.version)
		}
	}
}

func TestNCSCCCCSSecurelistSeedsAreHeadlineOnly(t *testing.T) {
	sql := ncscCCCSSecurelistMigration
	for _, id := range []string{"uk-ncsc", "cccs-alerts-advisories", "cccs-news-events-guidance", "kaspersky-securelist"} {
		if !strings.Contains(sql, "'"+id+"'") {
			t.Errorf("missing source %s", id)
		}
	}
	if got := strings.Count(sql, "'headline_link'"); got != 4 {
		t.Errorf("headline_link count = %d, want 4", got)
	}
	for _, banned := range []string{"'full_text'", "'system_summary'", "'verbatim_excerpt'", "http://"} {
		if strings.Contains(sql, banned) {
			t.Errorf("unexpected %s", banned)
		}
	}
	if !strings.Contains(sql, "Open Government Licence v3.0") || !strings.Contains(sql, "Securelist blog") {
		t.Error("required attribution text missing")
	}
}

func TestCCCSAtomFeedMigrationAvoidsRedirects(t *testing.T) {
	sql := cccsAtomFeedsMigration
	for _, id := range []string{"cccs-alerts-advisories", "cccs-news-events-guidance"} {
		if !strings.Contains(sql, "'"+id+"'") {
			t.Errorf("missing source %s", id)
		}
	}
	if got := strings.Count(sql, "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed="); got != 2 {
		t.Errorf("atom feed URL count = %d, want 2", got)
	}
	if strings.Contains(sql, "/rss/") || strings.Contains(sql, "http://") {
		t.Error("migration must not use redirecting or insecure URLs")
	}
}

func TestNYDFSMigrationSeedsHeadlinesOnlySource(t *testing.T) {
	sql := nydfsIndustryLettersMigration
	for _, want := range []string{
		"'nydfs-industry-letters'",
		"https://www.dfs.ny.gov/industry_guidance/industry_letters",
		"https://www.dfs.ny.gov/disclaimer",
		"'headline_link'",
		"'nydfs_industry_letters_html'",
		"true",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration missing %q", want)
		}
	}
	if strings.Contains(sql, "http://") || strings.Contains(sql, "'system_summary'") {
		t.Error("migration must use HTTPS and prohibit modified content")
	}
}

func TestSchemaNewerThanBinaryIsRefused(t *testing.T) {
	known := migrations[len(migrations)-1].version
	if err := checkSchemaNotNewer(known); err != nil {
		t.Fatal(err)
	}
	if err := checkSchemaNotNewer(known + 1); err == nil {
		t.Fatal("expected a newer schema to be refused")
	}
}
