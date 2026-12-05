import os, csv
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
A = os.environ.get("GMB_DECK_ASSETS", os.path.join(HERE, "..", "assets"))
OUT = os.path.join(REPO, "presentation", "good-morning-breach-journey.pptx")
URL = "https://github.com/Dano-SanDog/good-morning-breach/commit/"

def rgb(h): return RGBColor.from_string(h.lstrip("#"))
INK, IND, NEUT, WHITE = rgb("#1D1A3B"), rgb("#2E2A8C"), rgb("#EFEEF5"), rgb("#FFFFFF")
MUTED, HAIR, DAWN, SEL = rgb("#4E4A6B"), rgb("#D9D7E5"), rgb("#F4B740"), rgb("#E3E1F2")
RISK = [rgb(c) for c in ("#A3142E", "#A8420A", "#7A5B00", "#2C6A47", "#4B5574")]
FONT = "Calibri"

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
W, H = prs.slide_width, prs.slide_height
BLANK = prs.slide_layouts[6]

rows = {r["sha"]: r for r in csv.DictReader(open(os.path.join(HERE, "history.csv")))}

def rect(s, x, y, w, h, fill, line=None, shape=MSO_SHAPE.RECTANGLE):
    r = s.shapes.add_shape(shape, x, y, w, h)
    r.fill.solid(); r.fill.fore_color.rgb = fill
    if line is None: r.line.fill.background()
    else: r.line.color.rgb = line
    r.shadow.inherit = False
    return r

def text(s, x, y, w, h, runs, size=18, color=INK, bold=False, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, spacing=1.1):
    tb = s.shapes.add_textbox(x, y, w, h); tf = tb.text_frame; tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.05)
    if isinstance(runs, str): runs = [runs]
    for i, para in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align; p.line_spacing = spacing
        if isinstance(para, str): para = [(para, {})]
        for t, o in para:
            r = p.add_run(); r.text = t
            f = r.font; f.name = FONT; f.size = Pt(o.get("size", size)); f.bold = o.get("bold", bold)
            f.color.rgb = o.get("color", color); f.italic = o.get("italic", False)
            if "link" in o: r.hyperlink.address = o["link"]
    return tb

def bullets(s, x, y, w, h, items, size=17, color=INK):
    tb = s.shapes.add_textbox(x, y, w, h); tf = tb.text_frame; tf.word_wrap = True
    for i, it in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(8); p.line_spacing = 1.05
        r = p.add_run(); r.text = "\u25A0  "; r.font.size = Pt(size - 6); r.font.color.rgb = IND; r.font.name = FONT
        if isinstance(it, tuple):
            b, rest = it
            r = p.add_run(); r.text = b; r.font.bold = True; r.font.size = Pt(size); r.font.color.rgb = color; r.font.name = FONT
            r = p.add_run(); r.text = rest; r.font.size = Pt(size); r.font.color.rgb = color; r.font.name = FONT
        else:
            r = p.add_run(); r.text = it; r.font.size = Pt(size); r.font.color.rgb = color; r.font.name = FONT
    return tb

def picture(s, path, x, y, maxw, maxh, border=True):
    iw, ih = Image.open(path).size
    scale = min(maxw / iw, maxh / ih)
    w, h = int(iw * scale), int(ih * scale)
    px, py = x + (maxw - w) // 2, y + (maxh - h) // 2
    if border: rect(s, px - Emu(12700), py - Emu(12700), w + Emu(25400), h + Emu(25400), HAIR)
    return s.shapes.add_picture(path, px, py, w, h)

def page(title, kicker=None, bg=NEUT):
    s = prs.slides.add_slide(BLANK)
    rect(s, 0, 0, W, H, bg)
    rect(s, 0, 0, W, Inches(0.9), INK)
    s.shapes.add_picture(os.path.join(REPO, "src", "assets", "icon.png"), Inches(0.35), Inches(0.15), Inches(0.6), Inches(0.6))
    text(s, Inches(1.1), Inches(0.12), Inches(8.3) if kicker else Inches(11.8), Inches(0.66), title, size=28, color=WHITE, bold=True, anchor=MSO_ANCHOR.MIDDLE)
    if kicker:
        text(s, Inches(9.4), Inches(0.12), Inches(3.6), Inches(0.66), kicker, size=13, color=DAWN, bold=True, align=PP_ALIGN.RIGHT, anchor=MSO_ANCHOR.MIDDLE)
    return s

def notes(s, t): s.notes_slide.notes_text_frame.text = t

MILESTONES = [("ac7b67e", "Start", "Nov 13"), ("e2d7fe0", "~1,000", "Nov 18"), ("fdfa993", "~2,000", "Nov 20"),
              ("d1c441e", "~4,000", "Nov 20"), ("65249bc", "~6,000", "Nov 23"), ("4fce60d", "~7,000", "Dec 2")]

def timeline(s, active):
    y = Inches(6.72); x0 = Inches(1.3); x1 = W - Inches(1.3)
    rect(s, x0, y + Inches(0.12), x1 - x0, Inches(0.04), HAIR)
    step = (x1 - x0) // (len(MILESTONES) - 1)
    for i, (sha, lab, d) in enumerate(MILESTONES):
        cx = x0 + step * i
        on = sha == active
        done = [m[0] for m in MILESTONES].index(active) >= i
        dot = Inches(0.28) if on else Inches(0.18)
        rect(s, cx - dot // 2, y + Inches(0.14) - dot // 2, dot, dot, RISK[0] if on else (IND if done else HAIR), shape=MSO_SHAPE.OVAL)
        lbl = f"{lab} credits" if lab not in ("Start",) else "Specs"
        text(s, cx - Inches(1.1), y + Inches(0.26), Inches(2.2), Inches(0.5), [lbl, d], size=10, spacing=1.0,
             color=RISK[0] if on else MUTED, bold=on, align=PP_ALIGN.CENTER)

def statbar(s, sha, sources, y=Inches(5.75)):
    r = rows[sha]
    stats = [(f"{int(r['go']):,}", "lines of Go"), (f"{int(r['ts']):,}", "lines of TypeScript"),
             (r["mig"], "DB migrations"), (r["tests"], "test files"), (sources, "feeds, 5 orgs" if sources == "9" else "feeds, 13 orgs"), (r["files"], "files in repo")]
    x = Inches(0.6); w = (W - Inches(1.2)) // len(stats)
    for i, (n, l) in enumerate(stats):
        bx = x + w * i
        rect(s, bx + Inches(0.05), y, w - Inches(0.1), Inches(0.85), WHITE)
        rect(s, bx + Inches(0.05), y, Inches(0.07), Inches(0.85), RISK[min(i, 4)])
        text(s, bx + Inches(0.2), y + Inches(0.02), w - Inches(0.3), Inches(0.5), n, size=24, bold=True, color=INK)
        text(s, bx + Inches(0.2), y + Inches(0.48), w - Inches(0.3), Inches(0.35), l, size=12, color=MUTED)

# ---------- 1. Title ----------
s = prs.slides.add_slide(BLANK)
rect(s, 0, 0, W, H, INK)
picture(s, os.path.join(REPO, "src", "assets", "logo.png"), Inches(0.8), Inches(1.0), Inches(5.6), Inches(5.0), border=False)
text(s, Inches(6.9), Inches(0.9), Inches(6), Inches(2.6), "From workshop specs to a working morning breach feed", size=38, color=WHITE, bold=True)
text(s, Inches(6.9), Inches(3.7), Inches(6), Inches(0.6), "Community Inspired. Security Driven. AI Powered.", size=20, color=DAWN, bold=True)
text(s, Inches(6.9), Inches(4.45), Inches(6), Inches(1.4),
     ["Three weeks, 7,000 Copilot credits, 65 commits",
      "Nov 13 \u2013 Dec 2, 2026"], size=18, color=HAIR)
text(s, Inches(6.9), Inches(5.9), Inches(6), Inches(0.5),
     "github.com/Dano-SanDog/good-morning-breach", size=14, color=WHITE)
notes(s, "Open with the one-line story: a crowdsourced workshop idea became a private cybersecurity news application over about three weeks, built with AI-assisted development. The repository documents a NAS deployment target, not proof of a running installation.")

# ---------- 2. Origin ----------
s = page("Where it started", "Before Nov 13")
bullets(s, Inches(0.7), Inches(1.3), Inches(7.2), Inches(4.5), [
    ("SD CyberCon workshop. ", "A two-hour AI project development workshop led by Jim Manico of Manicode Security."),
    ("Crowdsourced concept. ", "Participants came up with the idea together: a private morning briefing of cybersecurity news, ranked by risk."),
    ("Foundational templates. ", "Jim provided templates for requirements, architecture, security rules, design, and responsible and ethical data collection."),
    ("The handoff. ", "The specs arrived as an original upstream repo (Ahdoga/good-morning-breach), with no application code yet."),
], size=19)
rect(s, Inches(8.4), Inches(1.3), Inches(4.3), Inches(4.4), WHITE)
rect(s, Inches(8.4), Inches(1.3), Inches(0.1), Inches(4.4), DAWN)
text(s, Inches(8.7), Inches(1.5), Inches(3.9), Inches(4.0), [
    [("The brief", {"bold": True, "size": 22})],
    "",
    "\u201cWhat needs me this morning?\u201d",
    "",
    "Answer it in under a minute: riskiest stories first, a link to each original source, and a 07:00 alert.",
], size=17)
timeline(s, "ac7b67e")
notes(s, "Credit Jim Manico and the workshop participants. The wording matches ACKNOWLEDGMENTS.md and AUTHORS.md.")

# ---------- 3. Starting point ----------
s = page("Day 0: Jim Manico's starting point", "Nov 13 \u2022 commit ac7b67e")
docs = [("REQUIREMENTS.md", "FR-1 to FR-10, NFRs"), ("DESIGN.md", "palette, risk spine, screens"),
        ("ARCHITECTURE.md", "Go + Gin, React, PostgreSQL"), ("SECURITY.md", "SC-001 to SC-092 rules"),
        ("Sources report", "licensed feeds and limits"), ("AGENTS.md", "rules for AI agents")]
for i, (n, d) in enumerate(docs):
    cx = Inches(0.6) + (i % 2) * Inches(2.85); cy = Inches(1.25) + (i // 2) * Inches(1.05)
    rect(s, cx, cy, Inches(2.7), Inches(0.9), WHITE)
    rect(s, cx, cy, Inches(0.07), Inches(0.9), IND)
    text(s, cx + Inches(0.15), cy + Inches(0.05), Inches(2.5), Inches(0.4), n, size=14, bold=True)
    text(s, cx + Inches(0.15), cy + Inches(0.45), Inches(2.5), Inches(0.4), d, size=12, color=MUTED)
text(s, Inches(0.6), Inches(4.45), Inches(5.6), Inches(1.2), [
    [("8 PRs in one day. ", {"bold": True}), ("14 files, 0 lines of code. The first logo was a ", {}), ("dawn sun", {"bold": True}), (" (left).", {})]], size=15)
picture(s, f"{A}/old-logo-512.png", Inches(0.6), Inches(5.15), Inches(1.4), Inches(1.4), border=False)
text(s, Inches(2.1), Inches(5.4), Inches(4), Inches(0.9), [[("The design mock-up (right) was a static HTML page with sample stories. It showed the target before any code existed.", {"color": MUTED})]], size=13)
picture(s, f"{A}/preview-dash.png", Inches(6.4), Inches(1.25), Inches(6.4), Inches(5.2))
timeline(s, "ac7b67e")
notes(s, "Everything on this slide is specification. The screenshot is design/preview.html at commit ac7b67e. It includes a Cloudflare Radar panel that was later dropped from scope.")

# ---------- 4-8. Milestones ----------
MS = [
    ("e2d7fe0", "~1,000 credits: first working slice", "Nov 16\u201318", "9", [
        ("Scaffold. ", "Go + Gin server with the React app embedded, TLS on localhost, and security headers."),
        ("First news. ", "RSS collection from CERT-EU, then SANS ISC, CERT-FR, CISA, and EFF, respecting source polling intervals."),
        ("Analysis. ", "Headline categories, risk and sentiment, plus pinned MITRE ATT&CK tags."),
        ("Accounts. ", "Sign-in, admin account management, and TOTP codes (later removed)."),
        ("Dashboard. ", "Filters, source health, and alert preferences. Alert delivery was not yet implemented."),
    ], "Scaffold to dashboard in three days. The ATT&CK bundle was pinned with a SHA-256 hash from the start (SC-024)."),
    ("fdfa993", "~2,000 credits: morning alert ships", "Nov 19\u201320", "24", [
        ("Email alert. ", "Scheduled email alert delivery was implemented (PR #1)."),
        ("Source expansion. ", "UK NCSC, Canadian Cyber Centre, Securelist, CISA KEV, GitHub Advisories, FBI IC3, NVD, HIBP, and Hacker News."),
        ("Scope cut. ", "Dropped ACSC, Reddit, Cloudflare, EPSS, Vulnrichment, and abuse.ch (PR #6)."),
        ("Admin tools. ", "Admins can edit categories and data sources."),
        ("Smarter analysis. ", "Local semantic analysis, CVE extraction, and related stories."),
    ], "Analysis stays local: no story content leaves the machine, and no LLM API is called."),
    ("d1c441e", "~4,000 credits: the big day", "Nov 20", "24", [
        ("Audit pass. ", "Retention job and an hourly poll cap (PR #12)."),
        ("TOTP removed. ", "Sign-in became password-only by owner decision (PR #13)."),
        ("Delivery. ", "SMTP (TLS/STARTTLS) and Slack support with encrypted, write-only webhooks."),
        ("SMS in and out. ", "Twilio SMS was added (PR #17) and removed the same evening (PR #19)."),
        ("UI pass. ", "Visual checks at 390 px and 1440 px, then a full project review."),
    ], "The busiest day: 18 commits. Try fast, keep what works, and record why something was cut."),
    ("65249bc", "~6,000 credits: rights, brand, polish", "Nov 22\u201323", "24", [
        ("Content-rights gate. ", "One function decides what each source's license allows to be shown (PR #22)."),
        ("New logo. ", "The flaming shield and gauge replaced the dawn sun (PR #23)."),
        ("Gated excerpts. ", "Excerpts and excerpt search, only where licenses allow them."),
        ("Excerpt review. ", "Admins approve excerpts from conditional-license sources one story at a time (PR #28)."),
        ("Ops. ", "Tests, backup and restore docs, and a check that refuses a newer database schema."),
    ], "Licensing turned into code: the gate fails closed, and a guard test checks output types."),
    ("4fce60d", "~7,000 credits: Dec 2 snapshot", "Nov 25 \u2013 Dec 2", "24", [
        ("Deployment. ", "Ubuntu VM on Synology NAS documented as the deployment target (PR #29)."),
        ("Credits. ", "Standard project attribution and an About section (PRs #30\u201331)."),
        ("Home LAN. ", "Direct HTTPS on the trusted home network with a private CA (PR #34)."),
        ("Branded alerts. ", "Alerts show the sending server and time, with a centered logo."),
        ("Extra recipients. ", "Admins can send their own alert to up to 3 more email addresses (PR #36)."),
    ], "Email and Slack alerts support a default 07:00 schedule."),
]
for sha, title, when, feeds, items, foot in MS:
    s = page(title, f"{when} \u2022 commit {sha}")
    shot = next((f"{A}/snap-{sha}-{n}.png" for n in ("dash-stories", "dash", "signin") if os.path.exists(f"{A}/snap-{sha}-{n}.png")), None)
    if shot:
        picture(s, shot, Inches(0.6), Inches(1.2), Inches(6.3), Inches(4.35))
        bx = Inches(7.15)
        bw = Inches(5.6)
    else:
        bx, bw = Inches(0.7), Inches(12)
    bullets(s, bx, Inches(1.15), bw, Inches(3.6), items, size=14 if shot else 15)
    text(s, bx, Inches(4.75), bw, Inches(0.85), [[("Illustrative screenshot; credit mapping is approximate.", {"italic": True, "color": IND})]], size=14)
    statbar(s, sha, feeds)
    timeline(s, sha)
    extra = [n for n in ("settings", "admin", "email") if os.path.exists(f"{A}/snap-{sha}-{n}.png")]
    notes(s, f"Snapshot: {URL}{sha}\n{foot}\n"
             f"The credit amount is approximate. Snapshots were matched to project milestones, not to measured billing. Screenshots contain illustrative sample stories; email images are previews, not real sends.\n"
             + (f"More screenshots for this snapshot: {', '.join('snap-'+sha+'-'+e+'.png' for e in extra)} in presentation/assets/." if extra else ""))

# ---------- 9. Growth chart ----------
s = page("Growth over three weeks", "Every commit, Nov 13 \u2013 Dec 2")
picture(s, f"{A}/growth-chart.png", Inches(0.5), Inches(1.1), Inches(12.3), Inches(5.0), border=False)
text(s, Inches(0.6), Inches(6.2), Inches(12), Inches(0.9), [
    [("0 \u2192 17,233 lines of code, 0 \u2192 28 migrations, 0 \u2192 33 test files. ", {"bold": True}),
     ("Most code existed by the Nov 20 snapshot. Credit labels are approximate, not measured billing.", {"color": MUTED})]], size=15)
notes(s, "Lines counted with wc -l over every .go, .ts and .tsx file at each commit. Note the drops on Nov 20: TOTP and SMS were removed.")

# ---------- 10. Cut ----------
s = page("What we cut, and why", "Saying no is a feature")
cuts = [("SMS alerts (Twilio)", "Added and removed on Nov 20 (PRs #17, #19). Slack and the Slack phone app already give mobile push, without phone-number storage or SMS costs.", RISK[0]),
        ("TOTP second factor", "Removed in PR #13 by owner decision. The residual risk is recorded in SECURITY.md, with compensating controls: HIBP check, Argon2id, lockout.", RISK[1]),
        ("Reddit, Cloudflare Radar/Zero Wire", "Removed from scope by owner decision (FR-1.2, FR-1.7 withdrawn).", RISK[2]),
        ("ACSC, EPSS, Vulnrichment, abuse.ch", "ACSC's site blocked the collector; all were dropped by owner decision.", RISK[3]),
        ("Sources that forbid redisplay", "OTX, GreyNoise, OpenPhish, Spamhaus DROP, and Shadowserver are never collected (FR-1.15).", RISK[4])]
for i, (h, d, c) in enumerate(cuts):
    y = Inches(1.2) + Inches(1.05) * i
    rect(s, Inches(0.6), y, Inches(12.1), Inches(0.92), WHITE)
    rect(s, Inches(0.6), y, Inches(0.1), Inches(0.92), c)
    text(s, Inches(0.85), y + Inches(0.06), Inches(3.6), Inches(0.8), h, size=16, bold=True, anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(4.5), y + Inches(0.06), Inches(8.1), Inches(0.8), d, size=14, color=MUTED, anchor=MSO_ANCHOR.MIDDLE)
notes(s, "Each cut is recorded in REQUIREMENTS.md with its number kept for traceability.")

# ---------- 11. Lessons ----------
s = page("Lessons and what's next")
text(s, Inches(0.7), Inches(1.2), Inches(5.8), Inches(0.5), "What worked", size=22, bold=True, color=IND)
bullets(s, Inches(0.7), Inches(1.8), Inches(5.8), Inches(4.6), [
    ("Specs first. ", "Jim's templates gave every AI session a source of truth: REQUIREMENTS, DESIGN, ARCHITECTURE, SECURITY."),
    ("Incremental PRs. ", "The implementation evolved across pull requests through #36."),
    ("Security as rules. ", "Numbered SC-rules that are tested in code, not just written down."),
    ("Ethical data. ", "Every source has a license record, and a content-rights gate enforces it."),
], size=16)
text(s, Inches(7.0), Inches(1.2), Inches(5.8), Inches(0.5), "What's next", size=22, bold=True, color=IND)
bullets(s, Inches(7.0), Inches(1.8), Inches(5.8), Inches(4.6), [
    "Use permitted article text and structured feed fields in analysis",
    "More licensed sources as their terms allow",
    "Two-minute warning before the idle sign-out",
    "Keep dependencies patched (govulncheck, npm audit)",
], size=16)
notes(s, "Adjust the 'next' list to your own roadmap.")

# ---------- 12. Credits ----------
s = page("Credits")
cred = [("Participants in the two-hour AI project development workshop at SD CyberCon", "Collectively conceived the original Good Morning Breach concept through crowdsourcing."),
        ("Jim Manico of Manicode Security", "Led the workshop and provided instruction and foundational project templates for application architecture, security requirements, project planning, and responsible and ethical data collection."),
        ("Dan Beaulieu (Dano-SanDog)", "Developed the functional application: implementation, enhancements, technical decision-making, testing, troubleshooting, deployment, and ongoing maintenance.")]
for i, (who, role) in enumerate(cred):
    y = Inches(1.2) + Inches(1.35) * i
    rect(s, Inches(0.6), y, Inches(12.1), Inches(1.2), WHITE)
    rect(s, Inches(0.6), y, Inches(0.1), Inches(1.2), [DAWN, IND, RISK[0]][i])
    text(s, Inches(0.9), y + Inches(0.08), Inches(11.6), Inches(0.45), who, size=17, bold=True)
    text(s, Inches(0.9), y + Inches(0.5), Inches(11.6), Inches(0.7), role, size=14, color=MUTED)
text(s, Inches(0.6), Inches(5.35), Inches(12.1), Inches(1.6), [
    [("Development methodology: ", {"bold": True}), ("AI-assisted software development using GitHub Copilot and Visual Studio Code.", {})],
    [("Project tagline: ", {"bold": True}), ("Community Inspired. Security Driven. AI Powered.", {})],
    [("Original upstream: ", {"bold": True}), ("github.com/Ahdoga/good-morning-breach", {"link": "https://github.com/Ahdoga/good-morning-breach", "color": IND}),
     ("    Current: ", {"bold": True}), ("github.com/Dano-SanDog/good-morning-breach", {"link": "https://github.com/Dano-SanDog/good-morning-breach", "color": IND})],
    [("Also uses third-party software, fonts, MITRE ATT&CK data, and licensed news sources under their own terms.", {"color": MUTED, "size": 12})],
], size=14)
notes(s, "Role wording is copied from AUTHORS.md.")

# ---------- 13. Appendix ----------
s = page("Appendix: snapshot commits and method")
tbl = s.shapes.add_table(7, 4, Inches(0.6), Inches(1.2), Inches(12.1), Inches(3.8)).table
hdr = ["Slide", "Commit", "Date", "Link"]
data = [("Start (specs)", "ac7b67e", "2026-11-13")] + [(m[1] + (" credits" if m[1] != "Start" else ""), m[0], "") for m in MILESTONES[1:]]
dates = {"e2d7fe0": "2026-11-18", "fdfa993": "2026-11-20", "d1c441e": "2026-11-20", "65249bc": "2026-11-23", "4fce60d": "2026-12-02"}
for c, h in enumerate(hdr):
    cell = tbl.cell(0, c); cell.text = h
    cell.fill.solid(); cell.fill.fore_color.rgb = INK
    for p in cell.text_frame.paragraphs:
        for r in p.runs: r.font.color.rgb = WHITE; r.font.bold = True; r.font.size = Pt(14); r.font.name = FONT
for i, (lab, sha, d) in enumerate(data, start=1):
    vals = [lab, sha, d or dates[sha], URL + sha]
    for c, v in enumerate(vals):
        cell = tbl.cell(i, c); cell.text = v
        cell.fill.solid(); cell.fill.fore_color.rgb = WHITE if i % 2 else SEL
        for p in cell.text_frame.paragraphs:
            for r in p.runs:
                r.font.size = Pt(13); r.font.color.rgb = INK; r.font.name = FONT
                if c == 3: r.hyperlink.address = v; r.font.color.rgb = IND
tbl.columns[0].width = Inches(2.2); tbl.columns[1].width = Inches(1.4); tbl.columns[2].width = Inches(1.6); tbl.columns[3].width = Inches(6.9)
text(s, Inches(0.6), Inches(5.2), Inches(12.1), Inches(1.9), [
    [("Credit levels are approximate. ", {"bold": True}),
     ("Snapshots are matched to project milestones, not to measured billing. If your Copilot billing shows the exact date each threshold was crossed, use the last commit before that date.", {})],
    [("Metrics: ", {"bold": True}), ("line counts are wc -l over .go/.ts/.tsx files; news feeds are data_sources rows seeded by migrations. App screenshots use illustrative sample stories, not real events.", {"color": MUTED})],
], size=13)
notes(s, "Snapshot commits were selected to represent development milestones, not verified credit thresholds. Screenshot stories are illustrative; email images are previews. See presentation/README.md for the full caveats.")

os.makedirs(os.path.dirname(OUT), exist_ok=True)
prs.save(OUT)
print("saved", OUT, len(prs.slides), "slides")
