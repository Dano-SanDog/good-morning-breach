package ingest

import (
	"testing"
	"time"
)

func TestParseNYDFSIndustryLettersKeepsCybersecurityHeadlinesOnly(t *testing.T) {
	body := []byte(`<!doctype html><table><thead><tr>
		<th>Date Published</th><th>Subject Matter</th><th>Category</th>
	</tr></thead><tbody>
		<tr><td>2026-12-03</td><td><a href="/industry-guidance/industry-letters/il20261203-transitioning-to-post-quantum-cryptography">Cybersecurity Advisory: Transitioning to Post-Quantum Cryptography</a></td><td>Cybersecurity</td></tr>
		<tr><td>2026-12-03</td><td><a href="/industry-guidance/industry-letters/agentic-ai">Request for Information</a></td><td>All Entities</td></tr>
		<tr><td>2026-12-02</td><td><a href="https://attacker.example/industry-guidance/industry-letters/advisory">Fake item</a></td><td>Cybersecurity</td></tr>
	</tbody></table>`)

	items, received, skipped, ok := parseNYDFSIndustryLetters(body)
	if !ok || received != 2 || skipped != 1 || len(items) != 1 {
		t.Fatalf("items=%d received=%d skipped=%d ok=%v", len(items), received, skipped, ok)
	}
	item := items[0]
	if item.Title != "Cybersecurity Advisory: Transitioning to Post-Quantum Cryptography" ||
		item.CanonicalURL != "https://www.dfs.ny.gov/industry-guidance/industry-letters/il20261203-transitioning-to-post-quantum-cryptography" ||
		item.Excerpt != "" {
		t.Fatalf("unexpected item: %+v", item)
	}
	if item.PublishedAt == nil || !item.PublishedAt.Equal(time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("published date = %v", item.PublishedAt)
	}
}

func TestParseNYDFSIndustryLettersRejectsUnexpectedPage(t *testing.T) {
	if _, _, _, ok := parseNYDFSIndustryLetters([]byte(`<html><body>Unavailable</body></html>`)); ok {
		t.Fatal("expected an unexpected page to be rejected")
	}
}
