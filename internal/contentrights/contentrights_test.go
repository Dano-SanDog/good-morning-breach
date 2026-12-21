package contentrights

import "testing"

func src(policy, rights string) Source { return Source{Policy: policy, Rights: rights} }

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		sources []Source
		want    Allowance
	}{
		{"no sources fails closed", nil, Allowance{}},
		{"headline only", []Source{src(PolicyHeadlineLink, RightsLicensed)}, Allowance{}},
		{"verbatim excerpt has no summary (FR-8.9)", []Source{src(PolicyVerbatimExcerpt, RightsLicensed)}, Allowance{Excerpt: true}},
		{"system summary", []Source{src(PolicySystemSummary, RightsLicensed)}, Allowance{Summary: true}},
		{"full text", []Source{src(PolicyFullText, RightsLicensed)}, Allowance{Excerpt: true, Summary: true}},
		{"all rights reserved is headline only (FR-1.21)", []Source{src(PolicyFullText, RightsAllRightsReserved)}, Allowance{}},
		{"unknown policy", []Source{src("everything", RightsLicensed)}, Allowance{}},
		{"unknown rights", []Source{src(PolicyFullText, "")}, Allowance{}},
		{"most restrictive source wins", []Source{src(PolicyFullText, RightsLicensed), src(PolicyHeadlineLink, RightsLicensed)}, Allowance{}},
		{"excerpt and summary sources intersect", []Source{src(PolicyVerbatimExcerpt, RightsLicensed), src(PolicyFullText, RightsLicensed)}, Allowance{Excerpt: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Resolve(tt.sources); got != tt.want {
				t.Fatalf("Resolve = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestGateAlwaysKeepsHeadlineAndLink(t *testing.T) {
	raw := Raw{Title: "T", URL: "https://example.org/a", Excerpt: "E", Summary: "S"}
	if got := Gate(raw, nil); got != (Content{Title: "T", URL: raw.URL}) {
		t.Fatalf("no sources: %+v", got)
	}
	if got := Gate(raw, []Source{src(PolicyVerbatimExcerpt, RightsLicensed)}); got.Excerpt != "E" || got.Summary != "" {
		t.Fatalf("verbatim: %+v", got)
	}
	if got := Gate(raw, []Source{src(PolicyHeadlineLink, RightsAllRightsReserved)}); got.Excerpt != "" || got.Summary != "" {
		t.Fatalf("all rights reserved: %+v", got)
	}
}

func TestValidateSource(t *testing.T) {
	if err := ValidateSource(src(PolicySystemSummary, RightsAllRightsReserved)); err == nil {
		t.Fatal("all rights reserved with a summary must be rejected")
	}
	if err := ValidateSource(src(PolicyHeadlineLink, RightsAllRightsReserved)); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSource(src(PolicyHeadlineLink, "")); err == nil {
		t.Fatal("empty rights class must be rejected")
	}
}

func TestParseSourcesRejectsBadJSON(t *testing.T) {
	if _, err := ParseSources([]byte("{")); err == nil {
		t.Fatal("expected error")
	}
	got, err := ParseSources([]byte(`[{"policy":"headline_link","rights":"licensed"}]`))
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestConditionalSourceNeedsStoryApproval(t *testing.T) {
	raw := Raw{Title: "T", URL: "U", Excerpt: "E"}
	cond := Source{Policy: PolicyVerbatimExcerpt, Rights: RightsConditional}
	if got := Gate(raw, []Source{cond}); got.Excerpt != "" {
		t.Fatalf("unapproved conditional story showed an excerpt: %+v", got)
	}

	cond.Approved = true
	if got := Gate(raw, []Source{cond}); got.Excerpt != "E" || got.Summary != "" {
		t.Fatalf("approved conditional: %+v", got)
	}
	// One unapproved conditional source keeps the story closed (most restrictive wins).
	mixed := []Source{cond, {Policy: PolicyVerbatimExcerpt, Rights: RightsConditional}}
	if got := Gate(raw, mixed); got.Excerpt != "" {
		t.Fatalf("mixed: %+v", got)
	}
	if !MayHoldExcerpt(Source{Policy: PolicyVerbatimExcerpt, Rights: RightsConditional}) ||
		MayHoldExcerpt(Source{Policy: PolicyHeadlineLink, Rights: RightsConditional}) {
		t.Fatal("storage rule wrong")
	}
}

func TestProductLabelRequiresPermissionAndAnIdentifiableProduct(t *testing.T) {
	raw := Raw{
		Title: "CVE-2026-156317: Floci 1.5.8 before 2.7.0 contains a vulnerability in Lambda hot-reload",
		URL:   "https://nvd.nist.gov/vuln/detail/CVE-2026-156317",
	}
	allowed := src(PolicySystemSummary, RightsLicensed)
	if got := Gate(raw, []Source{allowed}); got.LinkLabel != "Floci" || got.Title != raw.Title {
		t.Fatalf("allowed product label: %+v", got)
	}
	for _, sources := range [][]Source{
		nil,
		{src(PolicyHeadlineLink, RightsLicensed)},
		{src(PolicyVerbatimExcerpt, RightsLicensed)},
		{allowed, src(PolicyHeadlineLink, RightsLicensed)},
		{{Policy: PolicySystemSummary, Rights: RightsConditional}},
	} {
		if got := Gate(raw, sources); got.LinkLabel != "" {
			t.Fatalf("restricted sources exposed label: %+v", got)
		}
	}
	for _, title := range []string{
		"CVE-2026-156317: A vulnerability in Floci 1.5.8 allows access",
		"CVE-2026-156317: Up to version 1.5.8 of Floci has a vulnerability",
		"CVE-2026-156317: Floci 1.5.8 is not affected by the vulnerability",
		"CVE-2026-156317: Floci update released",
		"CVE-2026-156317",
	} {
		if got := Gate(Raw{Title: title}, []Source{allowed}); got.LinkLabel != "" || got.Title != title {
			t.Errorf("ambiguous title %q: %+v", title, got)
		}
	}
}
