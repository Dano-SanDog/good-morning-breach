package alerting

import (
	"html"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Dano-SanDog/good-morning-breach/internal/contentrights"
	xhtml "golang.org/x/net/html"
)

func TestAlertOriginAndGreeting(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	story := Story{Title: "Security news", URL: "https://example.org/news", Risk: "High"}
	for _, clock := range []struct {
		now  time.Time
		want string
	}{
		{time.Date(2026, 12, 1, 15, 30, 5, 0, time.UTC), "Dec 1, 2026 at 7:30am PST"},
		{time.Date(2026, 7, 1, 14, 4, 5, 0, time.UTC), "Jul 1, 2026 at 7:04am PDT"},
		{time.Date(2026, 12, 1, 21, 30, 5, 0, time.UTC), "Dec 1, 2026 at 1:30pm PST"},
	} {
		for _, stories := range [][]Story{nil, {story}} {
			settings := Settings{TimeZone: "America/Los_Angeles", MinimumRisk: "Medium"}
			message, err := Render(stories, settings, clock.now)
			if err != nil {
				t.Fatal(err)
			}
			slack, err := RenderSlack(stories, settings, clock.now)
			if err != nil {
				t.Fatal(err)
			}
			want := "This report was sent on " + clock.want + " by the " + hostname + " server."
			for name, part := range map[string]string{
				"email text": message.Text,
				"email HTML": html.UnescapeString(message.HTML),
				"Slack":      slack,
			} {
				if strings.Count(part, want) != 1 {
					t.Errorf("%s must contain one sending timestamp and actual hostname", name)
				}
				if strings.Contains(part, "Good morning") || strings.Contains(part, "*Good Morning Breach*:") ||
					strings.Contains(part, "Good Morning Breach: there") {
					t.Errorf("%s still contains a redundant greeting", name)
				}
			}
		}
	}
}

func TestRenderProjectCredit(t *testing.T) {
	story := Story{Title: "Security news", URL: "https://example.org/news", Risk: "High"}
	for _, stories := range [][]Story{nil, {story}} {
		message, err := Render(stories, Settings{TimeZone: "UTC", MinimumRisk: "Medium"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{message.Text, message.HTML} {
			for _, want := range []string{
				"Community Inspired. Security Driven. AI Powered.",
				"Concept: SD CyberCon workshop participants.",
				"Templates and guidance: Jim Manico, Manicode Security.",
				"Application development and maintenance: Dan Beaulieu (Dano-SanDog).",
				"GitHub Copilot and Visual Studio Code.",
				"Have I Been Pwned",
				"CC BY-NC-SA 4.0",
			} {
				if strings.Count(part, want) != 1 {
					t.Errorf("expected exactly one %q in rendered email part", want)
				}
			}
		}
	}
}

func TestRenderCVEsRelatedAndAttribution(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	story := Story{
		Title: "Exploit for CVE-2026-1234", URL: "https://example.org/a", Sources: []string{"Have I Been Pwned"},
		Attributions: []string{"Source: Have I Been Pwned (https://haveibeenpwned.com), CC BY 4.0."},
		Categories:   []string{"Data Breach"}, Risk: "Critical", Sentiment: "Negative",
		CVEs:    []string{"CVE-2026-1234", `CVE-<b>`},
		Related: []RelatedStory{{Title: "Other <i>report</i>", URL: "https://example.net/b", CVE: "CVE-2026-1234"}},
	}
	message, err := Render([]Story{story}, Settings{TimeZone: "UTC", MinimumRisk: "Low"}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CVE: CVE-2026-1234", "Other", "https://example.net/b", "haveibeenpwned.com"} {
		if !strings.Contains(message.Text, want) || !strings.Contains(message.HTML, strings.ReplaceAll(want, "CVE: ", "CVE: ")) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(message.HTML, "<i>") || strings.Contains(message.HTML, "CVE-<b>") || strings.Contains(message.Text, "CVE-<b>") {
		t.Fatal("untrusted text was not escaped or validated")
	}
	if strings.Contains(message.Text, "MITRE") || strings.Contains(message.HTML, "MITRE") {
		t.Fatal("MITRE notice shown without ATT&CK tags")
	}
}

func TestRenderUnsafeLinksAndControlCharacters(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	for _, link := range []string{"javascript:alert(1)", "http://example.org/a", "https://user:pw@example.org/", "//example.org", "https://example.org/a b", ""} {
		story := Story{Title: "Title\r\nBcc: x@example.org", URL: link, Risk: "High", Sentiment: "Neutral",
			Sources: []string{"S"}, Categories: []string{"Other"},
			Techniques: []Technique{{ID: "T1190", Name: "N", URL: "http://attack.mitre.org/techniques/T1190/"}}}
		message, err := Render([]Story{story}, Settings{TimeZone: "UTC", MinimumRisk: "Low"}, now)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(message.HTML, "<a ") || strings.Contains(message.HTML, "href") {
			t.Fatalf("link %q rendered as an anchor: %s", link, message.HTML)
		}
		if strings.ContainsAny(message.Subject, "\r\n") || strings.Contains(message.Text, "\r") {
			t.Fatalf("control characters survived for %q", link)
		}
		if strings.Contains(message.Text, "javascript:") || strings.Contains(message.Text, "http://") {
			t.Fatalf("unsafe link in text part for %q", link)
		}
	}
}

func TestProductLabelLinksAcrossAlertFormats(t *testing.T) {
	title := "CVE-2026-156317: Floci 1.5.8 before 2.7.0 contains a vulnerability in Lambda"
	url := "https://nvd.nist.gov/vuln/detail/CVE-2026-156317"
	content := contentrights.Gate(contentrights.Raw{Title: title, URL: url}, []contentrights.Source{
		{Policy: contentrights.PolicySystemSummary, Rights: contentrights.RightsLicensed},
	})
	story := Story{Content: content, Sources: []string{"NVD Critical CVEs"}, Risk: "High", CVEs: []string{"CVE-2026-156317"}}
	settings := Settings{TimeZone: "UTC", MinimumRisk: "Medium"}
	message, err := Render([]Story{story}, settings, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	slack, err := RenderSlack([]Story{story}, settings, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, part := range map[string]string{"email HTML": message.HTML, "email text": message.Text, "Slack": slack} {
		for _, want := range []string{"Floci", url, "CVE-2026-156317", "Product label by Good Morning Breach.", "Original record source: NVD Critical CVEs"} {
			if !strings.Contains(part, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		if strings.Contains(part, title) {
			t.Errorf("%s contains the long headline", name)
		}
	}
	if !strings.Contains(message.HTML, `href="`+url+`"`) || !strings.Contains(slack, "<"+url+"|Floci>") {
		t.Fatal("product label is not linked to the source record")
	}
}

// Outputs render only the gated excerpt; no summary is ever generated or shown.
func TestOutputsEmitExcerptButNeverSummary(t *testing.T) {
	story := Story{Content: contentrights.Content{Title: "T", URL: "https://example.org/a", Excerpt: "SECRET-EXCERPT", Summary: "SECRET-SUMMARY"},
		Sources: []string{"Example"}, Risk: "High", Categories: []string{"Malware"}}
	settings := Settings{TimeZone: "UTC", MinimumRisk: "Medium"}
	msg, err := Render([]Story{story}, settings, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	slack, err := RenderSlack([]Story{story}, settings, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	all := msg.HTML + msg.Text + slack
	if strings.Contains(all, "SECRET-SUMMARY") || !strings.Contains(all, "SECRET-EXCERPT") {
		t.Fatal("outputs must carry the excerpt and never the summary")
	}
}

func TestEmailCarriesInlineLogo(t *testing.T) {
	message := Message{Subject: "s", Text: "plain", HTML: `<img src="cid:` + logoCID + `">`, LogoPNG: logoEmailPNG}
	raw, err := buildMessage("a@example.org", "b@example.org", message, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, want := range []string{"multipart/related", "Content-Id: <" + logoCID + ">", "image/png", "cid:" + logoCID} {
		if !strings.Contains(strings.ToLower(got), strings.ToLower(want)) {
			t.Errorf("message missing %q", want)
		}
	}
	if len(logoEmailPNG) == 0 || len(logoEmailPNG) > 60*1024 {
		t.Errorf("logo size %d out of range", len(logoEmailPNG))
	}
	rendered, err := Render(nil, Settings{TimeZone: "UTC", MinimumRisk: "Medium"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered.HTML, "cid:"+logoCID) || strings.Contains(rendered.Text, "cid:") || len(rendered.LogoPNG) == 0 {
		t.Error("rendered alert must reference the inline logo only in HTML")
	}
}

func TestEmailLogoUsesCenteredPresentationCell(t *testing.T) {
	message, err := Render(nil, Settings{TimeZone: "UTC", MinimumRisk: "Medium"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root, err := xhtml.Parse(strings.NewReader(message.HTML))
	if err != nil {
		t.Fatal(err)
	}
	var image *xhtml.Node
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "img" {
			image = node
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	if image == nil || image.Parent == nil || image.Parent.Data != "td" {
		t.Fatal("email logo must be inside a table cell for email-client centering")
	}
	aligned := false
	for _, attribute := range image.Parent.Attr {
		if attribute.Key == "align" && attribute.Val == "center" {
			aligned = true
		}
	}
	if !aligned {
		t.Fatal("email logo cell must use the center alignment attribute")
	}
}

func TestSlackPayloadStartsWithLogoImageBlock(t *testing.T) {
	payload := slackPayload("*Good Morning Breach*: one\n" + strings.Repeat("line of text\n", 400))
	if payload.Blocks[0].Type != "image" || payload.Blocks[0].ImageURL != SlackLogoURL || payload.Blocks[0].AltText == "" {
		t.Fatalf("first block = %+v", payload.Blocks[0])
	}
	if len(payload.Blocks) < 3 {
		t.Fatalf("long text should split into sections, got %d blocks", len(payload.Blocks))
	}
	for _, block := range payload.Blocks[1:] {
		if block.Type != "section" || len(block.Text.Text) > 3000 {
			t.Fatalf("bad section block %+v", block)
		}
	}
}

func TestEveryAlertCarriesSourceNotices(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	settings := Settings{TimeZone: "UTC", MinimumRisk: "Low"}
	story := Story{Title: "A", URL: "https://example.org/a", Sources: []string{"X"}, Risk: "Low", Sentiment: "Neutral"}
	for _, stories := range [][]Story{nil, {story}} {
		message, err := Render(stories, settings, now)
		if err != nil {
			t.Fatal(err)
		}
		slack, err := RenderSlack(stories, settings, now)
		if err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]string{"text": message.Text, "html": message.HTML, "slack": slack} {
			for _, want := range []string{"haveibeenpwned.com", "CC BY-NC-SA 4.0"} {
				if !strings.Contains(got, want) {
					t.Fatalf("%s alert with %d stories missing %q", name, len(stories), want)
				}
			}
		}
	}
}
