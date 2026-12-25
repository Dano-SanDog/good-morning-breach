import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { CatalogAdmin, hasLicenceRecord, parseCatalogCategories, parseCatalogSources, sourceRequestBody } from "./CatalogAdmin";
import { IdleWarningDialog, RiskCountBar, formatInZone } from "./DashboardParts";
import { parseReviewStories } from "./ReviewStories";
import { About, ProjectCredit } from "./About";
import { App, DashboardNotices, ExternalStoryLink, getSafeExternalURL, parseAlertSettings, parseChannelView, parseResetToken, parseSourceStatuses, parseStories, storyFilterQuery } from "./App";

test("renders the application title", () => {
  const markup = renderToStaticMarkup(createElement(App));
  expect(markup).toContain("Good Morning Breach");
});

test("shared project credits recognize the community, framework, developer, and tools", () => {
  const credit = renderToStaticMarkup(createElement(ProjectCredit));
  const dashboard = renderToStaticMarkup(createElement(DashboardNotices));
  for (const text of [
    "Community Inspired. Security Driven. AI Powered.",
    "Concept: SD CyberCon workshop participants.",
    "Templates and guidance: Jim Manico, Manicode Security.",
    "Application development and maintenance: Dan Beaulieu (Dano-SanDog).",
    "GitHub Copilot and Visual Studio Code",
  ]) {
    expect(credit).toContain(text);
    expect(dashboard).toContain(text);
  }
  expect(dashboard).toContain("About Good Morning Breach");
  expect(dashboard).toContain("This product uses the NVD API");
  expect(dashboard).toContain("© 2026 The MITRE Corporation");
  expect(dashboard).toContain("Have I Been Pwned");
});

test("About explains provenance and retains both repository links", () => {
  const markup = renderToStaticMarkup(createElement(About));
  for (const text of [
    "two-hour AI project development workshop at SD CyberCon",
    "led by Jim Manico.",
    "responsible and ethical data collection",
    "technical decision-making, testing, troubleshooting, deployment, and ongoing maintenance",
    'href="https://github.com/Ahdoga/good-morning-breach"',
    'href="https://github.com/Dano-SanDog/good-morning-breach"',
    'rel="noopener noreferrer"',
  ]) {
    expect(markup).toContain(text);
  }
});

test("renders story titles as text and rejects unsafe external links", () => {
  const markup = renderToStaticMarkup(
    createElement(ExternalStoryLink, {
      story: {
        id: 1,
        title: "<b>untrusted</b>",
        url: "javascript:alert(1)",
        linkLabel: "",
        excerpt: "",
        sources: ["CERT-EU"],
        attributions: ["Source: CERT-EU"],
        publishedAt: null,
        categories: ["Other"],
        risk: "Informational",
        sentiment: "Neutral",
        zeroDay: false,
        attackTechniques: [],
        cves: [],
        related: [],
      },
    }),
  );
  expect(markup).toContain("&lt;b&gt;untrusted&lt;/b&gt;");
  expect(markup).not.toContain("<a ");
  expect(getSafeExternalURL("https://example.org/advisory")?.hostname).toBe("example.org");
  expect(getSafeExternalURL("https://trusted.example@evil.example/")).toBeNull();
});

test("renders a product label as a source link and identifies its origin", () => {
  const parsed = parseStories({
    stories: [{
      id: 1, title: "Long vulnerability headline", linkLabel: "Floci",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2026-156317",
      sources: ["NVD Critical CVEs"], attributions: [], publishedAt: null,
      categories: ["Vulnerability"], risk: "High", sentiment: "Negative",
      attackTechniques: [], cves: ["CVE-2026-156317"], related: [],
    }],
  });
  expect(parsed).not.toBeNull();
  if (!parsed) throw new Error("story was rejected");
  const markup = renderToStaticMarkup(createElement(ExternalStoryLink, { story: parsed[0] }));
  expect(markup).toContain('href="https://nvd.nist.gov/vuln/detail/CVE-2026-156317"');
  expect(markup).toContain(">Floci</a>");
  expect(markup).toContain("Product label by Good Morning Breach.");
  expect(markup).toContain("Original record");
  expect(markup).not.toContain("Long vulnerability headline");
});

test("parses analysis labels as plain text and rejects invalid score values", () => {
  const parsed = parseStories({
    stories: [{
      id: 1,
      title: "<b>untrusted</b>",
      url: "https://example.org/advisory",
      sources: ["CERT-EU"],
      attributions: ["Source: CERT-EU"],
      publishedAt: null,
      categories: ["__proto__"],
      risk: "High",
      sentiment: "Negative",
      attackTechniques: [{
        id: "T1190",
        name: "Exploit Public-Facing Application",
        tactics: ["Initial Access"],
        url: "https://attack.mitre.org/techniques/T1190/",
      }],
      cves: ["CVE-2026-1111"],
      related: [{ id: 2, title: "Other", url: "https://example.org/b", cve: "CVE-2026-1111" }],
    }],
  });

  expect(parsed?.[0]?.categories).toEqual(["__proto__"]);
  expect(parsed?.[0]?.risk).toBe("High");
  expect(parsed?.[0]?.sentiment).toBe("Negative");
  expect(parsed?.[0]?.attributions).toEqual(["Source: CERT-EU"]);
  expect(parsed?.[0]?.attackTechniques[0]?.url).toBe("https://attack.mitre.org/techniques/T1190/");
  expect(parsed?.[0]?.cves).toEqual(["CVE-2026-1111"]);
  expect(parsed?.[0]?.related[0]?.id).toBe(2);
  expect(Object.prototype).not.toHaveProperty("polluted");

  expect(parseStories({
    stories: [{
      id: 1,
      title: "Headline",
      url: "https://example.org/advisory",
      sources: ["CERT-EU"],
      attributions: ["Source: CERT-EU"],
      publishedAt: null,
      categories: ["Other"],
      risk: "Severe",
      sentiment: "Neutral",
      attackTechniques: [],
      cves: [],
      related: [],
    }],
  })).toBeNull();

  expect(parseStories({
    stories: [{
      id: 1,
      title: "Headline",
      url: "https://example.org/advisory",
      sources: ["CERT-EU"],
      attributions: ["Source: CERT-EU"],
      publishedAt: null,
      categories: ["Other"],
      risk: "High",
      sentiment: "Negative",
      attackTechniques: [],
      cves: ["not-a-cve"],
      related: [],
    }],
  })).toBeNull();

  expect(parseStories({
    stories: [{
      id: 1,
      title: "Headline",
      url: "https://example.org/advisory",
      sources: ["CERT-EU"],
      attributions: ["Source: CERT-EU"],
      publishedAt: null,
      categories: ["Other"],
      risk: "High",
      sentiment: "Negative",
      cves: [],
      related: [],
      attackTechniques: [{
        id: `T1190"><script`,
        name: "Invalid",
        tactics: ["Initial Access"],
        url: "https://evil.example/techniques/T1190/",
      }],
    }],
  })).toBeNull();
});

test("validates source health data before displaying it", () => {
  const status = {
    id: "feed", name: "<feed>", enabled: true, lastSuccessAt: null,
    lastFailureAt: "2026-01-01T00:00:00Z", lastFailureCause: "failed",
    failingSince: "2026-01-01T00:00:00Z", warning: true,
  };
  expect(parseSourceStatuses({ sources: [status] })?.[0]?.warning).toBe(true);
  expect(parseSourceStatuses({ sources: [{ ...status, failingSince: "invalid" }] })).toBeNull();
  expect(parseSourceStatuses({ sources: [{ ...status, warning: "true" }] })).toBeNull();
});

test("validates alert settings received from the server", () => {
  const settings = { enabled: true, time: "07:00", timeZone: "", days: [0, 1, 2, 3, 4, 5, 6], minimumRisk: "Medium" };
  expect(parseAlertSettings(settings)).toEqual(settings);
  expect(parseAlertSettings({ ...settings, days: [1, 1] })).toBeNull();
  expect(parseAlertSettings({ ...settings, days: [7] })).toBeNull();
  expect(parseAlertSettings({ ...settings, minimumRisk: "Severe" })).toBeNull();
});

test("builds inclusive local date ranges and rejects incomplete ranges", () => {
  const filters = { search: "patch & fix", category: "", risk: "High", source: "", attack: "", start: "2026-03-08", end: "2026-03-08" };
  const params = new URLSearchParams(storyFilterQuery(filters, 100));
  expect(params.get("search")).toBe("patch & fix");
  expect(params.get("offset")).toBe("100");
  const start = new Date(params.get("after")!);
  const end = new Date(params.get("before")!);
  expect(start.getDate()).toBe(8);
  expect(start.getHours()).toBe(0);
  expect(end.getDate()).toBe(9);
  expect(end.getHours()).toBe(0);
  expect(() => storyFilterQuery({ ...filters, end: "" }, 0)).toThrow("both");
  expect(() => storyFilterQuery({ ...filters, end: "2026-03-07" }, 0)).toThrow("valid");
});

test("accepts only well-formed reset tokens from the URL fragment", () => {
  expect(parseResetToken("#reset=abcDEF123")).toBe("abcDEF123");
  expect(parseResetToken("#reset=<script>")).toBe("");
  expect(parseResetToken("")).toBe("");
});

test("shows the required NVD, MITRE, and Have I Been Pwned notices", () => {
  const markup = renderToStaticMarkup(createElement(DashboardNotices));
  expect(markup).toContain("This product uses the NVD API but is not endorsed or certified by the NVD.");
  expect(markup).toContain("© 2026 The MITRE Corporation.");
  expect(markup).toContain("https://attack.mitre.org/resources/legal-and-branding/terms-of-use/");
  expect(markup).toContain("MITRE ATT&amp;CK® and ATT&amp;CK® are registered trademarks of The MITRE Corporation.");
  expect(markup).toContain("https://haveibeenpwned.com");
});

test("parses catalog categories and rejects malformed data", () => {
  expect(parseCatalogCategories({ categories: [{ id: "__proto__", name: "<b>x</b>", enabled: true, storyCount: 2 }] })?.[0].name).toBe("<b>x</b>");
  expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  expect(parseCatalogCategories({ categories: [{ id: "a", name: "A", enabled: "yes", storyCount: 0 }] })).toBeNull();
  expect(parseCatalogSources({ sources: [{ id: "a" }] })).toBeNull();
});

test("source request body converts hours to seconds and licence gate checks both fields", () => {
  const body = sourceRequestBody({
    name: "S", address: "https://example.org/feed", format: "rss", licenseName: "L", licenseUrl: "https://example.org/l",
    permittedUse: "p", attribution: "a", contentPolicy: "headline_link", rightsClass: "licensed", pollIntervalHours: "2",
    enabled: false, requireCompleteTitle: true,
  });
  expect(body.pollIntervalSeconds).toBe(7200);
  expect(body.rightsClass).toBe("licensed");
  const arr = sourceRequestBody({
    name: "S", address: "https://example.org/feed", format: "rss", licenseName: "L", licenseUrl: "https://example.org/l",
    permittedUse: "p", attribution: "a", contentPolicy: "full_text", rightsClass: "all_rights_reserved", pollIntervalHours: "2",
    enabled: false, requireCompleteTitle: true,
  });
  expect(arr.contentPolicy).toBe("headline_link");
  expect(hasLicenceRecord({ licenseName: "L", licenseUrl: "" })).toBe(false);
  expect(hasLicenceRecord({ licenseName: "L", licenseUrl: "https://example.org/l" })).toBe(true);
});

test("catalog admin renders without markup injection", () => {
  expect(renderToStaticMarkup(createElement(CatalogAdmin, {}))).toContain("Categories and sources");
});

test("validates channel settings received from the server", () => {
  const good = { emailEnabled: true, slackEnabled: false, slackWebhookSaved: true };
  expect(parseChannelView(good)).toEqual(good);
  expect(parseChannelView({ ...good, slackWebhookSaved: "yes" })).toBeNull();
  expect(parseChannelView(null)).toBeNull();
});

test("formats times in the saved time zone and falls back for an invalid zone", () => {
  const opts: Intl.DateTimeFormatOptions = { timeZone: undefined, hour: "2-digit", minute: "2-digit", hourCycle: "h23" };
  const instant = "2026-11-23T12:00:00Z";
  expect(formatInZone(instant, "Asia/Tokyo", opts)).toBe("21:00");
  expect(formatInZone(instant, "America/Los_Angeles", opts)).toBe("04:00");
  expect(() => formatInZone(instant, "Mars/Base", opts)).not.toThrow();
});

test("risk count bar orders by severity, counts per level, and hides when empty", () => {
  const markup = renderToStaticMarkup(createElement(RiskCountBar, { risks: ["Low", "Critical", "Low", "High"] }));
  expect(markup.indexOf("1 Critical")).toBeGreaterThan(-1);
  expect(markup.indexOf("1 Critical")).toBeLessThan(markup.indexOf("1 High"));
  expect(markup.indexOf("1 High")).toBeLessThan(markup.indexOf("2 Low"));
  expect(markup).not.toContain("Medium");
  expect(renderToStaticMarkup(createElement(RiskCountBar, { risks: [] }))).toBe("");
});

test("idle warning dialog announces the sign-out and offers to stay signed in", () => {
  const markup = renderToStaticMarkup(createElement(IdleWarningDialog, { onStay: () => {} }));
  expect(markup).toContain('role="alertdialog"');
  expect(markup).toContain("Stay signed in");
  expect(markup).toContain("about two minutes");
});

test("parseReviewStories validates the review payload", () => {
  const ok = { stories: [{ id: 1, title: "t", url: "https://e.test/a", excerpt: "x", sources: ["S"], publishedAt: "2026-11-23T00:00:00Z", approvedAt: null }] };
  expect(parseReviewStories(ok)?.[0].id).toBe(1);
  expect(parseReviewStories({ stories: [{ ...ok.stories[0], sources: [1] }] })).toBeNull();
  expect(parseReviewStories({})).toBeNull();
});
