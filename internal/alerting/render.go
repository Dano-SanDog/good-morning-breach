package alerting

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// logoEmailPNG is the 360 px logo sent inline (CID) with the HTML part, so no
// remote image is needed.
//
//go:embed assets/logo-email.png
var logoEmailPNG []byte

// logoCID is the Content-ID that the HTML part references as cid:good-morning-breach-logo.
const logoCID = "good-morning-breach-logo"

type Message struct {
	Subject string
	Text    string
	HTML    string
	// LogoPNG, when set, is attached inline to the HTML part under logoCID.
	LogoPNG []byte
}

type linkView struct {
	Text string
	URL  string // empty when the link is not a safe https link
}

type storyView struct {
	Story
	Link         linkView
	Published    string
	SourceList   string
	CategoryList string
	Preview      string
	ChipColor    string
	CVEList      string
	Related      []relatedView
	Section      string
}

type relatedView struct {
	Link linkView
	CVE  string
}

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// plain removes control characters and caps the length of untrusted text so it
// cannot inject headers or break the layout (NFR-3.4, SC-032).
func plain(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if runes := []rune(value); len(runes) > limit {
		value = string(runes[:limit-1]) + "…"
	}
	return value
}

// safeLink returns the link target only for an absolute https URL with a host and
// no credentials; otherwise it returns an empty string so no link is rendered.
func safeLink(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return ""
	}
	return parsed.String()
}

func plainList(values []string, limit int) string {
	cleaned := make([]string, 0, len(values))
	for _, value := range values {
		if value = plain(value, limit); value != "" {
			cleaned = append(cleaned, value)
		}
	}
	return strings.Join(cleaned, ", ")
}

func validCVEs(values []string) []string {
	var valid []string
	for _, value := range values {
		if cvePattern.MatchString(value) && len(valid) < 10 {
			valid = append(valid, value)
		}
	}
	return valid
}

var chipColors = map[string]string{
	"Critical":      "#A3142E",
	"High":          "#A8420A",
	"Medium":        "#7A5B00",
	"Low":           "#2C6A47",
	"Informational": "#4B5574",
}

// SourceNotices are carried by every alert, including one with no stories, so
// the required credits (FR-8.11, FR-8.12) never depend on the selected stories.
var SourceNotices = []string{
	"Breach data credit: Have I Been Pwned, https://haveibeenpwned.com.",
	"Summaries of SANS Internet Storm Center content are licensed CC BY-NC-SA 4.0, https://creativecommons.org/licenses/by-nc-sa/4.0/.",
}

const projectTagline = "Community Inspired. Security Driven. AI Powered."
const projectCredit = "Concept: SD CyberCon workshop participants. Templates and guidance: Jim Manico, Manicode Security. Application development and maintenance: Dan Beaulieu (Dano-SanDog). AI-assisted development with GitHub Copilot and Visual Studio Code."

func reportOrigin(now time.Time, location *time.Location) (string, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("read alert server hostname: %w", err)
	}
	hostname = plain(hostname, 253)
	if hostname == "" {
		return "", fmt.Errorf("alert server hostname is empty")
	}
	return fmt.Sprintf("This report was sent on %s by the %s server.",
		now.In(location).Format("Jan 2, 2006 at 3:04pm MST"), hostname), nil
}

var htmlTemplate = template.Must(template.New("alert").Parse(`<!doctype html>
<html lang="en"><body style="margin:0;padding:16px;background:#EFEEF5;color:#1D1A3B;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;font-size:16px;line-height:1.5">
<div style="max-width:600px;margin:0 auto;background:#FFFFFF;padding:16px">
<table role="presentation" width="100%" border="0" cellpadding="0" cellspacing="0"><tr><td align="center" style="text-align:center;padding:0 0 12px"><img src="cid:good-morning-breach-logo" width="300" alt="Good Morning Breach" style="width:300px;max-width:100%;height:auto;border:0;vertical-align:middle"></td></tr></table>
<p style="font-size:12px;text-align:right;margin:0 0 8px;color:#4E4A6B;overflow-wrap:anywhere">{{.Origin}}</p>
<p style="margin:0 0 16px;color:#4E4A6B">{{.Heading}}</p>
{{range .Stories}}{{if .Section}}<h2 style="font-size:19px;margin:16px 0 8px;color:#1D1A3B">{{.Section}}</h2>
{{end}}<div style="border-left:6px solid {{.ChipColor}};padding:8px 12px;margin:0 0 16px;border-top:1px solid #D9D7E5">
<span style="background:{{.ChipColor}};color:#FFFFFF;font-size:13px;font-weight:700;padding:2px 6px;border-radius:3px">{{.Risk}}</span>
<div style="font-size:18px;font-weight:600;margin:6px 0">{{if .Link.URL}}<a href="{{.Link.URL}}" style="color:#2E2A8C">{{.Link.Text}}</a>{{else}}{{.Link.Text}}{{end}}</div>
{{if .LinkLabel}}<div style="font-size:13px;color:#4E4A6B">Product label by Good Morning Breach. {{if .Link.URL}}<a href="{{.Link.URL}}" style="color:#2E2A8C">Original record</a>{{end}}</div>{{end}}
<div style="font-size:14px;color:#4E4A6B">{{if .LinkLabel}}Original record source{{else}}Source{{end}}: {{.SourceList}}. Published: {{.Published}}. Tone: {{.Sentiment}}.</div>
<div style="font-size:14px;color:#4E4A6B">Categories: {{.CategoryList}}</div>
{{if .Preview}}<div style="font-size:14px">{{.Preview}}</div>{{end}}
{{if .CVEList}}<div style="font-size:14px;color:#4E4A6B">CVE: {{.CVEList}}</div>{{end}}
{{if .Techniques}}<div style="font-size:14px">ATT&amp;CK: {{range $i, $t := .Techniques}}{{if $i}}, {{end}}<a href="{{$t.URL}}" style="color:#2E2A8C">{{$t.ID}} {{$t.Name}}</a> ({{range $j, $tac := $t.Tactics}}{{if $j}}, {{end}}{{$tac}}{{end}}){{end}}</div>{{end}}
{{if .Related}}<div style="font-size:14px;color:#4E4A6B">Related ({{range $i, $r := .Related}}{{if $i}}; {{end}}{{$r.CVE}}: {{if $r.Link.URL}}<a href="{{$r.Link.URL}}" style="color:#2E2A8C">{{$r.Link.Text}}</a>{{else}}{{$r.Link.Text}}{{end}}{{end}})</div>{{end}}
{{range .Attributions}}<div style="font-size:13px;color:#4E4A6B">{{.}}</div>
{{end}}</div>
{{end}}{{range .Notices}}<p style="font-size:13px;color:#4E4A6B;margin:0 0 8px">{{.}}</p>
{{end}}{{if .Techniques}}<p style="font-size:13px;color:#4E4A6B;margin:0">Technique tags: &copy; 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.</p>{{end}}
<p style="font-size:13px;color:#4E4A6B;margin:16px 0 8px"><strong>{{.ProjectTagline}}</strong></p>
<p style="font-size:13px;color:#4E4A6B;margin:0">{{.ProjectCredit}}</p>
</div></body></html>
`))

// Render builds the alert from already filtered, sorted, and rights-gated stories.
func Render(stories []Story, settings Settings, now time.Time) (Message, error) {
	return RenderOmitted(stories, settings, now, 0)
}

// RenderOmitted is Render with a note that omitted more eligible stories did
// not fit the limit.
func RenderOmitted(stories []Story, settings Settings, now time.Time, omitted int) (Message, error) {
	stories, zeroDays := OrderZeroDays(stories)
	location, err := time.LoadLocation(settings.TimeZone)
	if err != nil {
		return Message{}, fmt.Errorf("load alert time zone: %w", err)
	}
	origin, err := reportOrigin(now, location)
	if err != nil {
		return Message{}, err
	}
	var subject, heading string
	if len(stories) == 0 {
		subject = "Good Morning Breach: no new stories"
		heading = "There are no new stories at or above " + settings.MinimumRisk + " since your last alert."
	} else {
		noun := "stories"
		if len(stories) == 1 {
			noun = "story"
		}
		subject = fmt.Sprintf("Good Morning Breach: %d %s, highest risk %s", len(stories), noun, stories[0].Risk)
		heading = fmt.Sprintf("%d new %s at or above %s, highest risk first.", len(stories), noun, settings.MinimumRisk)
		if zeroDays > 0 {
			subject = fmt.Sprintf("Good Morning Breach: %d zero-day, %d %s", zeroDays, len(stories), noun)
			heading = fmt.Sprintf("%d new %s. Zero days are always shown; other stories are at or above %s, highest risk first.", len(stories), noun, settings.MinimumRisk)
		}
		if note := omittedNote(omitted); note != "" {
			heading += " " + note
		}
	}

	views := make([]storyView, 0, len(stories))
	var text strings.Builder
	text.WriteString(origin + "\n" + heading + "\n")
	anyTechniques := false
	for index, original := range stories {
		story := original
		story.Techniques = nil
		for _, technique := range original.Techniques {
			link := safeLink(technique.URL)
			if link == "" || len(story.Techniques) >= 8 {
				continue
			}
			story.Techniques = append(story.Techniques, Technique{
				ID: plain(technique.ID, 16), Name: plain(technique.Name, 100), URL: link,
				Tactics: strings.Split(plainList(technique.Tactics, 40), ", ")})
		}
		anyTechniques = anyTechniques || len(story.Techniques) > 0
		story.Attributions = nil
		for _, attribution := range original.Attributions {
			if cleaned := plain(attribution, 1000); cleaned != "" {
				story.Attributions = append(story.Attributions, cleaned)
			}
		}
		label := plain(story.LinkLabel, 100)
		if label == "" {
			label = plain(story.Title, 300)
		}
		view := storyView{
			Story:        story,
			Link:         linkView{Text: label, URL: safeLink(story.URL)},
			Published:    "unknown",
			SourceList:   plainList(story.Sources, 100),
			CategoryList: plainList(story.Categories, 60),
			Preview:      plain(story.Excerpt, 500),
			ChipColor:    chipColors[story.Risk],
			Section:      sectionTitle(index, zeroDays),
			CVEList:      strings.Join(validCVEs(story.CVEs), ", "),
		}
		for _, related := range story.Related {
			if len(view.Related) < 3 && cvePattern.MatchString(related.CVE) {
				view.Related = append(view.Related, relatedView{
					CVE: related.CVE, Link: linkView{Text: plain(related.Title, 200), URL: safeLink(related.URL)}})
			}
		}
		if story.PublishedAt != nil {
			view.Published = story.PublishedAt.In(location).Format("2 Jan 2006 15:04 MST")
		}
		views = append(views, view)

		if view.Section != "" {
			text.WriteString("\n== " + view.Section + " ==\n")
		}
		fmt.Fprintf(&text, "\n[%s] %s\n", story.Risk, view.Link.Text)
		if view.Link.URL != "" {
			text.WriteString(view.Link.URL + "\n")
		}
		sourceLabel := "Source"
		if story.LinkLabel != "" {
			text.WriteString("Product label by Good Morning Breach.")
			if view.Link.URL != "" {
				text.WriteString(" Original record linked above.")
			}
			text.WriteString("\n")
			sourceLabel = "Original record source"
		}
		fmt.Fprintf(&text, "%s: %s. Published: %s. Tone: %s.\nCategories: %s\n",
			sourceLabel, view.SourceList, view.Published, story.Sentiment, view.CategoryList)
		if view.Preview != "" {
			fmt.Fprintf(&text, "%s\n", view.Preview)
		}
		if view.CVEList != "" {
			text.WriteString("CVE: " + view.CVEList + "\n")
		}
		for _, technique := range story.Techniques {
			fmt.Fprintf(&text, "ATT&CK: %s %s (%s) %s\n", technique.ID, technique.Name, strings.Join(technique.Tactics, ", "), technique.URL)
		}
		for _, related := range view.Related {
			text.WriteString("Related (" + related.CVE + "): " + related.Link.Text)
			if related.Link.URL != "" {
				text.WriteString(" " + related.Link.URL)
			}
			text.WriteString("\n")
		}
		for _, attribution := range story.Attributions {
			text.WriteString(attribution + "\n")
		}
	}
	if anyTechniques {
		text.WriteString("\nTechnique tags: (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.\n")
	}

	text.WriteString("\n" + strings.Join(SourceNotices, "\n") + "\n")
	text.WriteString("\n" + projectTagline + "\n" + projectCredit + "\n")

	var body bytes.Buffer
	if err := htmlTemplate.Execute(&body, struct {
		Origin         string
		Heading        string
		Stories        []storyView
		Techniques     bool
		Notices        []string
		ProjectTagline string
		ProjectCredit  string
	}{origin, heading, views, anyTechniques, SourceNotices, projectTagline, projectCredit}); err != nil {
		return Message{}, fmt.Errorf("render alert HTML: %w", err)
	}
	return Message{Subject: subject, Text: text.String(), HTML: body.String(), LogoPNG: logoEmailPNG}, nil
}
