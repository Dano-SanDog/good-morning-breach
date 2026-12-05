# Search and filter wish list

These items are speculative follow-up work for the dashboard story search and filters. They are not implemented requirements and do not change the current architecture.

## User experience

- [ ] Replace exact category and source text fields with server-provided dropdowns or searchable multi-select controls.
- [ ] Add live search suggestions or autocomplete for story titles and excerpts.
- [ ] Add search relevance ranking and, where useful, highlighted matched text.
- [ ] Add selectable destination or location facets if stories gain destination metadata.
- [ ] Show an explanation beside the 200-character search limit.
- [ ] Preserve applied and draft filters across relevant sign-in and navigation flows.

## Search implementation

- [ ] Store a generated PostgreSQL text-search vector for title and eligible excerpt text.
- [ ] Add a GIN index for the stored text-search vector.
- [ ] Measure query plans and dashboard latency before and after the index.
- [ ] Replace offset pagination with keyset or opaque-cursor pagination if inserted stories make offsets unstable.
- [ ] Return filter and facet counts, if server-side faceted search becomes useful.
- [ ] Add trigram search or a dedicated search index only if ranked, fuzzy, or multilingual search is needed.
- [ ] Define whether “search titles” should search titles and excerpts or a separate title-only field.

## Content rights

- [ ] Keep every future search or suggestion result behind `contentrights.Gate`.
- [ ] Add conditional-license cases for title, excerpt, suggestions, and combined-source search.
- [ ] Ensure destination or location metadata is never inferred from untrusted collected text.

## Test coverage

- [ ] Add browser tests for typing a search, submitting it, and loading matching stories.
- [ ] Add browser tests for network and invalid-response failures.
- [ ] Add browser tests for Previous and Next paging and busy states.
- [ ] Add browser tests for removing individual filter chips and date chips.
- [ ] Add browser tests for the no-matching-stories state.
- [ ] Add server tests for UTF-8 character limits and Unicode search text.
- [ ] Add server tests for DST, fixed local-timezone date ranges, and timezone edge cases.
- [ ] Add database tests for conditional-source approval combinations and multi-source excerpts.
- [ ] Add database performance tests or query-plan checks before changing to a stored search vector.
- [ ] Add end-to-end tests that prove search input is safely encoded across the browser, HTTP API, and PostgreSQL.

## Risks to validate

- PostgreSQL locale and stemming changes may alter search behavior.
- A stored search vector must remain synchronized with story title and excerpt changes.
- Excerpt search must never bypass source policy or conditional-story approval.
- Offset pagination can skip or repeat stories as collection inserts new rows.
- Exact-name source and category filters are fragile and benefit from stable identifiers.
- Trigram and external search dependencies add maintenance and build cost, and are not needed unless PostgreSQL full-text search reaches a measured limitation.
