package ingest

import (
	"context"
	"errors"
	"fmt"
	"github.com/mmcdole/gofeed"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type memoryStore struct {
	sources       []Source
	completed     []Item
	failures      []string
	failedSources []string
	listError     error
	completeError error
	lockError     error
	unlockError   error
	lockCalls     int
	unlockCalls   int
	lockHeld      bool
}

func (s *memoryStore) AcquireCollectionLock(context.Context) (func(context.Context) error, error) {
	s.lockCalls++
	if s.lockError != nil {
		return nil, s.lockError
	}
	s.lockHeld = true
	return func(context.Context) error {
		s.unlockCalls++
		s.lockHeld = false
		return s.unlockError
	}, nil
}

func (s *memoryStore) ListEnabledSources(context.Context) ([]Source, error) {
	return s.sources, s.listError
}

func (s *memoryStore) CompleteCollection(_ context.Context, _ Source, _ Run, items []Item) (int, error) {
	if s.completeError != nil {
		return 0, s.completeError
	}
	s.completed = append(s.completed, items...)
	return len(items), nil
}

func (s *memoryStore) RecordFailure(_ context.Context, source Source, _ Run, cause string) error {
	s.failures = append(s.failures, cause)
	s.failedSources = append(s.failedSources, source.ID)
	return nil
}

func testSource(id string) Source {
	return Source{
		ID:            id,
		Name:          "CERT-EU",
		Address:       "https://cert.europa.eu/publications/security-advisories-rss",
		LicenseName:   "Creative Commons Attribution 4.0 International",
		LicenseURL:    "https://cert.europa.eu/legal-notice",
		PermittedUse:  "Reuse with attribution and indication of changes.",
		Attribution:   "Source: CERT-EU. Licensed under CC BY 4.0.",
		ContentPolicy: ContentHeadlineLink,
		Format:        FormatRSS,
		PollInterval:  24 * time.Hour,
	}
}

func TestRunNormalizesAndDeduplicatesFeedItems(t *testing.T) {
	store := &memoryStore{sources: []Source{testSource("cert-eu")}}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return feedResponse(`<?xml version="1.0"?>
			<rss version="2.0"><channel>
			<title>Feed</title><item>
			<title>&amp;lt;img src=x onerror=alert(1)&amp;gt; CERT-EU advisory</title>
			<link>https://cert.europa.eu/advisory/#section</link>
			<pubDate>Mon, 16 Nov 2026 10:00:00 GMT</pubDate>
			</item><item><title>Duplicate</title>
			<link>https://cert.europa.eu/advisory/</link></item>
			<item><title>Unsafe link</title><link>javascript:alert(1)</link></item>
			</channel></rss>`), nil
	})}
	collector, err := NewCollector(client, store)
	if err != nil {
		t.Fatal(err)
	}

	results, err := collector.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].ItemsReceived != 3 || results[0].ItemsSaved != 1 || results[0].ItemsSkipped != 2 {
		t.Fatalf("unexpected result: %+v", results)
	}
	if len(store.completed) != 1 {
		t.Fatalf("stored %d items, want 1", len(store.completed))
	}
	item := store.completed[0]
	if strings.ContainsAny(item.Title, "<>") || item.Title != "CERT-EU advisory" {
		t.Fatalf("title was not normalized to plain text: %q", item.Title)
	}
	if item.CanonicalURL != "https://cert.europa.eu/advisory/" {
		t.Fatalf("canonical URL = %q", item.CanonicalURL)
	}
	if item.PublishedAt == nil || item.PublishedAt.Location() != time.UTC {
		t.Fatalf("published timestamp was not normalized to UTC: %v", item.PublishedAt)
	}
}

func TestRunRecordsFailuresAndContinuesToOtherSources(t *testing.T) {
	first := testSource("unavailable")
	second := testSource("available")
	first.Address = "https://cert.europa.eu/unavailable"
	second.Address = "https://cert.europa.eu/available"
	store := &memoryStore{sources: []Source{first, second}}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if strings.Contains(request.URL.Path, "unavailable") {
			return nil, errors.New("network failure")
		}
		return feedResponse(`<rss version="2.0"><channel><title>Feed</title></channel></rss>`), nil
	})}
	collector, err := NewCollector(client, store)
	if err != nil {
		t.Fatal(err)
	}

	results, err := collector.Run(context.Background())
	if err == nil {
		t.Fatal("expected a collection failure")
	}
	if len(results) != 2 || results[0].Failure == "" || results[1].Failure != "" {
		t.Fatalf("unexpected results: %+v", results)
	}
	if len(store.failedSources) != 1 || store.failedSources[0] != "unavailable" {
		t.Fatalf("failed sources = %v", store.failedSources)
	}
}

func TestRunRecordsInvalidFeedAndContinues(t *testing.T) {
	first := testSource("invalid")
	second := testSource("valid")
	first.Address = "https://cert.europa.eu/invalid"
	second.Address = "https://cert.europa.eu/valid"
	store := &memoryStore{sources: []Source{first, second}}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if strings.Contains(request.URL.Path, "invalid") {
			return feedResponse(`<rss><channel><item>`), nil
		}
		return feedResponse(`<rss version="2.0"><channel><title>Feed</title></channel></rss>`), nil
	})}
	collector, err := NewCollector(client, store)
	if err != nil {
		t.Fatal(err)
	}

	results, err := collector.Run(context.Background())
	if err == nil || len(results) != 2 {
		t.Fatalf("Run() = (%v, %v), want an invalid-feed failure and continued collection", results, err)
	}
	if results[0].Failure != "feed document is invalid" || results[1].Failure != "" {
		t.Fatalf("unexpected results: %+v", results)
	}
	if len(store.failedSources) != 1 || store.failedSources[0] != "invalid" {
		t.Fatalf("failed sources = %v", store.failedSources)
	}
}

func TestRunRejectsOversizedFeedAndRecordsCause(t *testing.T) {
	store := &memoryStore{sources: []Source{testSource("large")}}
	body := `<rss version="2.0"><channel><title>` +
		strings.Repeat("x", maxFeedBytes+1) +
		`</title></channel></rss>`
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return feedResponse(body), nil
	})}
	collector, err := NewCollector(client, store)
	if err != nil {
		t.Fatal(err)
	}

	results, err := collector.Run(context.Background())
	if err == nil || len(results) != 1 {
		t.Fatalf("Run() = (%v, %v), want an oversized-feed failure", results, err)
	}
	if results[0].Failure != "feed response exceeds the 10 MiB limit" {
		t.Fatalf("failure = %q", results[0].Failure)
	}
	if len(store.failures) != 1 || store.failures[0] != results[0].Failure {
		t.Fatalf("recorded failures = %v", store.failures)
	}
}

func TestRunSkipsSourceAttemptedWithinItsPollInterval(t *testing.T) {
	lastSuccess := time.Now().Add(-48 * time.Hour)
	lastAttempt := time.Now().Add(-10 * time.Minute)
	source := testSource("failing")
	source.LastSuccessAt = &lastSuccess
	source.LastAttemptAt = &lastAttempt
	store := &memoryStore{sources: []Source{source}}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unexpected request")
	})}
	collector, err := NewCollector(client, store)
	if err != nil {
		t.Fatal(err)
	}
	results, err := collector.Run(context.Background())
	if err != nil || len(results) != 1 || !results[0].Skipped {
		t.Fatalf("results = %+v, err = %v", results, err)
	}
}

func TestDropExpiredSkipsItemsOlderThanRetention(t *testing.T) {
	now := time.Now()
	old, recent := now.Add(-366*24*time.Hour), now.Add(-time.Hour)
	items, dropped := dropExpired([]Item{
		{CanonicalURL: "https://e.test/old", PublishedAt: &old},
		{CanonicalURL: "https://e.test/recent", PublishedAt: &recent},
		{CanonicalURL: "https://e.test/undated"},
	}, now)
	if dropped != 1 || len(items) != 2 || items[0].CanonicalURL != "https://e.test/recent" {
		t.Fatalf("items = %+v, dropped = %d", items, dropped)
	}
}

func TestRunSkipsSourceUntilItsPollInterval(t *testing.T) {
	lastSuccess := time.Now().Add(-time.Hour)
	source := testSource("recent")
	source.LastSuccessAt = &lastSuccess
	store := &memoryStore{sources: []Source{source}}
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, fmt.Errorf("unexpected request")
	})}
	collector, err := NewCollector(client, store)
	if err != nil {
		t.Fatal(err)
	}

	results, err := collector.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].Skipped || requests != 0 {
		t.Fatalf("results = %+v, requests = %d", results, requests)
	}
}

func TestRunReleasesCollectionLockAfterSourceListingFailure(t *testing.T) {
	store := &memoryStore{listError: errors.New("database unavailable")}
	collector, err := NewCollector(&http.Client{}, store)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := collector.Run(context.Background()); err == nil {
		t.Fatal("expected source listing failure")
	}
	if store.lockCalls != 1 || store.unlockCalls != 1 || store.lockHeld {
		t.Fatalf("collection lock state: acquired %d times, released %d times, held = %v",
			store.lockCalls, store.unlockCalls, store.lockHeld)
	}
}

func TestRunReportsCollectionLockReleaseFailure(t *testing.T) {
	store := &memoryStore{unlockError: errors.New("unlock failed")}
	collector, err := NewCollector(&http.Client{}, store)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := collector.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "release collection lock") {
		t.Fatalf("Run() error = %v, want a lock-release failure", err)
	}
}

func TestSourceValidationRequiresLicenseRecordAndHTTPS(t *testing.T) {
	source := testSource("cert-eu")
	source.LicenseURL = "http://example.test/license"
	if err := source.Validate(); err == nil {
		t.Fatal("expected non-HTTPS license address to be rejected")
	}
	source = testSource("cert-eu")
	source.LicenseName = ""
	if err := source.Validate(); err == nil {
		t.Fatal("expected incomplete license record to be rejected")
	}
}

func feedResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/rss+xml"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func jsonResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestParseCISAKEVKeepsRecentEntriesWithNVDLinks(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	body := `{"vulnerabilities":[
		{"cveID":"CVE-2024-10441","vendorProject":"Synology","product":"DSM","vulnerabilityName":"<b>Escaping</b> flaw","dateAdded":"2026-11-18"},
		{"cveID":"CVE-2020-0001","vendorProject":"Old","product":"Thing","vulnerabilityName":"Old","dateAdded":"2020-01-01"},
		{"cveID":"bad\"><x","vendorProject":"V","product":"P","vulnerabilityName":"N","dateAdded":"2026-11-18"},
		{"cveID":"CVE-2024-10441","vendorProject":"Synology","product":"DSM","vulnerabilityName":"dup","dateAdded":"2026-11-18"}]}`
	items, received, skipped, ok := parseCISAKEV([]byte(body), now)
	if !ok || len(items) != 1 || received != 2 || skipped != 2 {
		t.Fatalf("items=%d received=%d skipped=%d ok=%v", len(items), received, skipped, ok)
	}
	if items[0].Title != "CVE-2024-10441: Synology DSM - Escaping flaw" ||
		items[0].CanonicalURL != "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2024-10441" ||
		items[0].PublishedAt == nil {
		t.Fatalf("unexpected item %+v", items[0])
	}
	if _, _, _, ok := parseCISAKEV([]byte(`{"x":1}`), now); ok {
		t.Fatal("expected a document without vulnerabilities to be invalid")
	}
}

func TestParseGitHubAdvisoriesRebuildsLinksFromValidIDs(t *testing.T) {
	body := `[
		{"ghsa_id":"GHSA-mc8w-wjhw-45x5","summary":"Pre-auth <i>file</i> read","html_url":"https://evil.example/x","published_at":"2026-11-18T10:00:00Z"},
		{"ghsa_id":"not-an-id","summary":"x","published_at":"2026-11-18T10:00:00Z"},
		{"ghsa_id":"GHSA-mc8w-wjhw-45x5","summary":"dup"}]`
	items, received, skipped, ok := parseGitHubAdvisories([]byte(body))
	if !ok || len(items) != 1 || received != 3 || skipped != 2 {
		t.Fatalf("items=%d received=%d skipped=%d ok=%v", len(items), received, skipped, ok)
	}
	if items[0].Title != "Pre-auth file read" ||
		items[0].CanonicalURL != "https://github.com/advisories/GHSA-mc8w-wjhw-45x5" ||
		items[0].PublishedAt == nil {
		t.Fatalf("unexpected item %+v", items[0])
	}
}

func TestRunCollectsJSONSourceAndRejectsInvalidJSON(t *testing.T) {
	source := testSource("ghsa")
	source.Format = FormatGitHubAdvisories
	source.Address = "https://api.github.com/advisories"
	body := `[{"ghsa_id":"GHSA-mc8w-wjhw-45x5","summary":"A flaw"}]`
	store := &memoryStore{sources: []Source{source}}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected Accept %q", r.Header.Get("Accept"))
		}
		return jsonResponse(body), nil
	})}
	collector, _ := NewCollector(client, store)
	if _, err := collector.Run(context.Background()); err != nil || len(store.completed) != 1 {
		t.Fatalf("err=%v completed=%d", err, len(store.completed))
	}

	store = &memoryStore{sources: []Source{source}}
	client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(`<html>`), nil
	})}
	collector, _ = NewCollector(client, store)
	if _, err := collector.Run(context.Background()); err == nil || len(store.failures) != 1 {
		t.Fatalf("expected a recorded failure, err=%v", err)
	}
}

func TestRunCollectsNYDFSIndustryLetters(t *testing.T) {
	source := testSource("nydfs")
	source.Name = "New York DFS Cybersecurity Industry Letters"
	source.Address = nydfsIndustryLettersURL
	source.Format = FormatNYDFSLetters
	source.CompleteTitles = true
	store := &memoryStore{sources: []Source{source}}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Accept") != "text/html" {
			t.Errorf("unexpected Accept %q", request.Header.Get("Accept"))
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
			Body: io.NopCloser(strings.NewReader(`<table><tr><th>Date Published</th><th>Subject Matter</th><th>Category</th></tr>
				<tr><td>2026-12-03</td><td><a href="/industry-guidance/industry-letters/quantum">Cybersecurity Advisory: Transitioning to Post-Quantum Cryptography</a></td><td>Cybersecurity</td></tr></table>`)),
		}, nil
	})}
	collector, err := NewCollector(client, store)
	if err != nil {
		t.Fatal(err)
	}
	results, err := collector.Run(context.Background())
	if err != nil || len(results) != 1 || results[0].ItemsSaved != 1 || len(store.completed) != 1 {
		t.Fatalf("results=%+v err=%v saved=%d", results, err, len(store.completed))
	}
}

func TestDecodeStrictAndEmptyDocuments(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	for name, body := range map[string]string{
		"kev trailing":   `{"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"2026-11-18"}]} {}`,
		"kev empty list": `{"vulnerabilities":[]}`,
	} {
		if _, _, _, ok := parseCISAKEV([]byte(body), now); ok {
			t.Errorf("%s: expected invalid", name)
		}
	}
	for name, body := range map[string]string{
		"ghsa trailing": `[{"ghsa_id":"GHSA-mc8w-wjhw-45x5","summary":"x"}] junk`,
		"ghsa empty":    `[]`,
	} {
		if _, _, _, ok := parseGitHubAdvisories([]byte(body)); ok {
			t.Errorf("%s: expected invalid", name)
		}
	}
}

func TestParseCISAKEVCutoffAndUnparseableDates(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	body := `{"vulnerabilities":[
		{"cveID":"CVE-2026-0001","vendorProject":"A","product":"A","vulnerabilityName":"A","dateAdded":"2026-10-20"},
		{"cveID":"CVE-2026-0002","vendorProject":"B","product":"B","vulnerabilityName":"B","dateAdded":"2026-10-19"},
		{"cveID":"CVE-2026-0003","vendorProject":"C","product":"C","vulnerabilityName":"C","dateAdded":"yesterday"}]}`
	items, received, skipped, ok := parseCISAKEV([]byte(body), now)
	if !ok || len(items) != 1 || items[0].Title[:13] != "CVE-2026-0001" || received != 1 || skipped != 1 {
		t.Fatalf("items=%+v received=%d skipped=%d ok=%v", items, received, skipped, ok)
	}
}

func TestContentTypeMustMatchSourceFormat(t *testing.T) {
	run := func(source Source, contentType string) (*memoryStore, error) {
		store := &memoryStore{sources: []Source{source}}
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			response := feedResponse(`<rss version="2.0"><channel></channel></rss>`)
			response.Header.Set("Content-Type", contentType)
			return response, nil
		})}
		collector, _ := NewCollector(client, store)
		_, err := collector.Run(context.Background())
		return store, err
	}
	jsonSource := testSource("kev")
	jsonSource.Format = FormatCISAKEV
	if store, err := run(jsonSource, "application/xml"); err == nil || store.failures[0] != "feed returned an unsupported content type" {
		t.Fatalf("JSON source accepted XML: %v %v", err, store.failures)
	}
	if store, err := run(testSource("rss"), "application/json"); err == nil || store.failures[0] != "feed returned an unsupported content type" {
		t.Fatalf("RSS source accepted JSON: %v %v", err, store.failures)
	}
}

func TestJSONSourceRejectsOversizedResponse(t *testing.T) {
	source := testSource("ghsa")
	source.Format = FormatGitHubAdvisories
	store := &memoryStore{sources: []Source{source}}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse("[" + strings.Repeat(" ", maxFeedBytes+1) + "]"), nil
	})}
	collector, _ := NewCollector(client, store)
	if _, err := collector.Run(context.Background()); err == nil || store.failures[0] != "feed response exceeds the 10 MiB limit" {
		t.Fatalf("err=%v failures=%v", err, store.failures)
	}
}

func TestSourceValidationChecksFormat(t *testing.T) {
	source := testSource("x")
	source.Format = ""
	if source.Validate() == nil {
		t.Fatal("expected empty format to be rejected")
	}
	source.Format = "csv"
	if source.Validate() == nil {
		t.Fatal("expected unknown format to be rejected")
	}
	for _, format := range []Format{FormatRSS, FormatCISAKEV, FormatGitHubAdvisories} {
		source.Format = format
		if err := source.Validate(); err != nil {
			t.Errorf("%s: %v", format, err)
		}
	}
}

func TestCompleteTitlesSkipsOverlongItems(t *testing.T) {
	long := strings.Repeat("a", maxTitleRunes+1)
	body := `<rss version="2.0"><channel>` +
		`<item><title>` + long + `</title><link>https://example.test/long</link></item>` +
		`<item><title>Short</title><link>https://example.test/short</link></item></channel></rss>`
	for _, complete := range []bool{true, false} {
		source := testSource("cccs")
		source.CompleteTitles = complete
		store := &memoryStore{sources: []Source{source}}
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return feedResponse(body), nil
		})}
		collector, _ := NewCollector(client, store)
		if _, err := collector.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		want := 2
		if complete {
			want = 1
		}
		if len(store.completed) != want {
			t.Errorf("complete=%v saved %d items, want %d", complete, len(store.completed), want)
		}
	}
}

func TestExcerptsStoredOnlyWhereRightsPermit(t *testing.T) {
	feed, err := gofeed.NewParser().ParseString(`<rss version="2.0"><channel><title>F</title><item><title>T</title>
		<link>https://example.org/a</link><description>&lt;p&gt;Hello &lt;b&gt;world&lt;/b&gt;&lt;/p&gt;</description></item></channel></rss>`)
	if err != nil {
		t.Fatal(err)
	}
	withExcerpt, _ := normalizeItems(feed, false, Source{ContentPolicy: ContentVerbatimExcerpt}.storesExcerpt(), false)
	headlineOnly, _ := normalizeItems(feed, false, Source{ContentPolicy: ContentHeadlineLink}.storesExcerpt(), false)
	reserved, _ := normalizeItems(feed, false, Source{ContentPolicy: ContentFullText, RightsClass: "all_rights_reserved"}.storesExcerpt(), false)
	if withExcerpt[0].Excerpt != "Hello world" || headlineOnly[0].Excerpt != "" || reserved[0].Excerpt != "" {
		t.Fatalf("excerpts = %q, %q, %q", withExcerpt[0].Excerpt, headlineOnly[0].Excerpt, reserved[0].Excerpt)
	}
}

func TestNormalizeItemsFlagsExploitedInTheWildWithoutStoringText(t *testing.T) {
	feed := &gofeed.Feed{Items: []*gofeed.Item{
		{Title: "Stable Channel Update for Desktop", Link: "https://example.org/a",
			Content: "<p>Google is aware that an exploit for CVE-2026-1111 exists in the wild.</p>"},
		{Title: "Beta Channel Update", Link: "https://example.org/b", Content: "<p>Minor fixes.</p>"},
	}}
	items, _ := normalizeItems(feed, false, false, true)
	if !items[0].ZeroDayHint || items[1].ZeroDayHint {
		t.Fatalf("zero-day hints = %v, %v", items[0].ZeroDayHint, items[1].ZeroDayHint)
	}
	if items[0].Excerpt != "" {
		t.Fatal("scanned text was stored as an excerpt")
	}
	plain, _ := normalizeItems(feed, false, false, false)
	if plain[0].ZeroDayHint {
		t.Fatal("hint set for a source that is not scanned")
	}
}
