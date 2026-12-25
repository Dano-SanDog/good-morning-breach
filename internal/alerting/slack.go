package alerting

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const slackPurpose = "slack_webhook"

var ErrInvalidWebhook = errors.New("not a Slack incoming webhook address")

// ValidateSlackWebhook accepts only https://hooks.slack.com/services/... with no
// userinfo, port, query, or fragment (SC-013, FR-4.16).
func ValidateSlackWebhook(raw string) (string, error) {
	if len(raw) > 300 || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return "", ErrInvalidWebhook
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "hooks.slack.com" ||
		parsed.User != nil || parsed.Port() != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.ForceQuery || parsed.Opaque != "" ||
		!strings.HasPrefix(parsed.Path, "/services/") || len(parsed.Path) <= len("/services/") ||
		strings.Contains(parsed.Path, "..") || strings.Contains(parsed.Path, "//") {
		return "", ErrInvalidWebhook
	}
	return parsed.String(), nil
}

type Unsealer interface {
	Open(purpose string, accountID int64, sealed []byte) ([]byte, error)
}

// SlackChannel posts the alert to a user-supplied incoming webhook.
type SlackChannel struct {
	client *http.Client
	box    Unsealer
	// target maps the validated webhook address to the address to post to. It is
	// the identity function outside tests.
	target func(string) string
}

func NewSlackChannel(client *http.Client, box Unsealer) *SlackChannel {
	return &SlackChannel{client: client, box: box, target: func(s string) string { return s }}
}

func (*SlackChannel) Name() string    { return ChannelSlack }
func (*SlackChannel) StoryLimit() int { return MaxStories }
func (*SlackChannel) Enabled(r Recipient) bool {
	return r.Contacts.SlackEnabled && len(r.Contacts.SlackWebhookSealed) > 0
}

func (c *SlackChannel) Deliver(ctx context.Context, r Recipient, stories []Story, now time.Time) error {
	raw, err := c.box.Open(slackPurpose, r.AccountID, r.Contacts.SlackWebhookSealed)
	if err != nil {
		return &DeliveryError{Cause: "saved Slack webhook could not be read"}
	}
	text, err := RenderSlackOmitted(stories, r.Settings, now, omittedFrom(ctx))
	if err != nil {
		return err
	}
	return c.post(ctx, string(raw), text)
}

// SendTest posts a short message to confirm the webhook works (FR-4.17).
func (c *SlackChannel) SendTest(ctx context.Context, webhook string) error {
	validated, err := ValidateSlackWebhook(webhook)
	if err != nil {
		return err
	}
	return c.post(ctx, validated, "Good Morning Breach: this is a test message. Your morning alert will arrive in this channel.")
}

func (c *SlackChannel) post(ctx context.Context, webhook, text string) error {
	validated, err := ValidateSlackWebhook(webhook)
	if err != nil {
		return &DeliveryError{Cause: "saved Slack webhook is not valid"}
	}
	body, err := json.Marshal(slackPayload(text))
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.target(validated), bytes.NewReader(body))
	if err != nil {
		return &DeliveryError{Cause: "Slack request could not be built"}
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		// url.Error text contains the webhook address, which is a secret (SC-070).
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return &DeliveryError{Cause: "Slack request failed", Err: err}
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	switch {
	case response.StatusCode == http.StatusOK:
		return nil
	case response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone:
		return &DeliveryError{Cause: fmt.Sprintf("Slack rejected the webhook (HTTP %d); replace it", response.StatusCode)}
	default:
		return &DeliveryError{Cause: fmt.Sprintf("Slack returned HTTP %d", response.StatusCode)}
	}
}

// slackText escapes the three characters Slack treats as control characters, so
// collected text cannot mention, link, or notify (SC-034).
func slackText(value string, limit int) string {
	value = plain(value, limit)
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(value)
}

func slackLink(rawURL, label string) string {
	link := safeLink(rawURL)
	if link == "" {
		return label
	}
	link = strings.NewReplacer("|", "%7C", "<", "%3C", ">", "%3E", "&", "%26").Replace(link)
	return "<" + link + "|" + label + ">"
}

// RenderSlack builds the Slack alert from already rights-gated stories.
func RenderSlack(stories []Story, settings Settings, now time.Time) (string, error) {
	return RenderSlackOmitted(stories, settings, now, 0)
}

// RenderSlackOmitted is RenderSlack with a note that omitted more eligible
// stories did not fit the limit.
func RenderSlackOmitted(stories []Story, settings Settings, now time.Time, omitted int) (string, error) {
	stories, zeroDays := OrderZeroDays(stories)
	location, err := time.LoadLocation(settings.TimeZone)
	if err != nil {
		return "", fmt.Errorf("load alert time zone: %w", err)
	}
	origin, err := reportOrigin(now, location)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	out.WriteString(slackText(origin, 500) + "\n")
	if len(stories) == 0 {
		out.WriteString("There are no new stories at or above " + slackText(settings.MinimumRisk, 20) + " since your last alert.\n")
		writeSlackNotices(&out)
		return out.String(), nil
	}
	noun := "stories"
	if len(stories) == 1 {
		noun = "story"
	}
	fmt.Fprintf(&out, "%d new %s at or above %s, highest risk first.\n",
		len(stories), noun, slackText(settings.MinimumRisk, 20))
	if note := omittedNote(omitted); note != "" {
		out.WriteString(note + "\n")
	}
	anyTechniques := false
	for index, story := range stories {
		if title := sectionTitle(index, zeroDays); title != "" {
			fmt.Fprintf(&out, "\n*%s*\n", slackText(title, 100))
		}
		label := story.Title
		sourceLabel := "Source"
		if story.LinkLabel != "" {
			label = story.LinkLabel
			sourceLabel = "Original record source"
		}
		fmt.Fprintf(&out, "\n*[%s]* %s\n", slackText(story.Risk, 20), slackLink(story.URL, slackText(label, 300)))
		if story.LinkLabel != "" {
			out.WriteString("Product label by Good Morning Breach.")
			if safeLink(story.URL) != "" {
				fmt.Fprintf(&out, " %s", slackLink(story.URL, "Original record"))
			}
			out.WriteString("\n")
		}
		published := "unknown"
		if story.PublishedAt != nil {
			published = story.PublishedAt.In(location).Format("2 Jan 2006 15:04 MST")
		}
		fmt.Fprintf(&out, "%s: %s. Published: %s. Tone: %s.\nCategories: %s\n",
			sourceLabel, slackText(strings.Join(story.Sources, ", "), 200), published, slackText(story.Sentiment, 20),
			slackText(strings.Join(story.Categories, ", "), 200))
		if story.Excerpt != "" {
			fmt.Fprintf(&out, "%s\n", slackText(story.Excerpt, 500))
		}
		if cves := validCVEs(story.CVEs); len(cves) > 0 {
			out.WriteString("CVE: " + strings.Join(cves, ", ") + "\n")
		}
		var tags []string
		for _, technique := range story.Techniques {
			if len(tags) >= 8 {
				break
			}
			if safeLink(technique.URL) == "" {
				continue
			}
			tags = append(tags, slackLink(technique.URL, slackText(technique.ID+" "+technique.Name, 120)))
		}
		if len(tags) > 0 {
			anyTechniques = true
			out.WriteString("ATT&amp;CK: " + strings.Join(tags, ", ") + "\n")
		}
		for _, attribution := range story.Attributions {
			if cleaned := slackText(attribution, 1000); cleaned != "" {
				out.WriteString(cleaned + "\n")
			}
		}
	}
	if anyTechniques {
		out.WriteString("\nTechnique tags: (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.\n")
	}
	writeSlackNotices(&out)
	return out.String(), nil
}

func writeSlackNotices(out *strings.Builder) {
	out.WriteString("\n")
	for _, notice := range SourceNotices {
		out.WriteString(slackText(notice, 300) + "\n")
	}
}

// SlackLogoURL is the public logo that Slack fetches for the image block.
// Webhooks cannot upload files, so it relies on this repository staying public
// and on the file existing on main.
const SlackLogoURL = "https://raw.githubusercontent.com/Dano-SanDog/good-morning-breach/main/internal/alerting/assets/logo-email.png"

type slackBlock struct {
	Type     string        `json:"type"`
	ImageURL string        `json:"image_url,omitempty"`
	AltText  string        `json:"alt_text,omitempty"`
	Text     *slackTextObj `json:"text,omitempty"`
}

type slackTextObj struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type slackBody struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks"`
}

// slackPayload puts the logo first, then the message in section blocks (each
// limited to 3000 characters by Slack). Text stays as the notification fallback.
func slackPayload(text string) slackBody {
	blocks := []slackBlock{{Type: "image", ImageURL: SlackLogoURL, AltText: "Good Morning Breach"}}
	var chunk strings.Builder
	flush := func() {
		if strings.TrimSpace(chunk.String()) != "" {
			blocks = append(blocks, slackBlock{Type: "section", Text: &slackTextObj{Type: "mrkdwn", Text: chunk.String()}})
		}
		chunk.Reset()
	}
	for _, line := range strings.SplitAfter(text, "\n") {
		if len(line) > 2900 {
			line = line[:2900]
		}
		if chunk.Len()+len(line) > 2900 {
			flush()
		}
		chunk.WriteString(line)
	}
	flush()
	if len(blocks) > 50 {
		blocks = blocks[:50]
	}
	return slackBody{Text: text, Blocks: blocks}
}
