# Presentation: the Good Morning Breach journey

`good-morning-breach-journey.pptx` is a 13-slide timeline deck. It follows the project from Jim Manico's workshop specifications (Nov 13) to the running service (Dec 2). Each slide has speaker notes.

| # | Slide | Snapshot commit |
|---|---|---|
| 1 | Title | — |
| 2 | Where it started (SD CyberCon workshop) | — |
| 3 | Day 0: Jim Manico's starting point | `ac7b67e` |
| 4 | About 1,000 credits: first working slice | `e2d7fe0` |
| 5 | About 2,000 credits: morning alert ships | `fdfa993` |
| 6 | About 4,000 credits: the big day | `d1c441e` |
| 7 | About 6,000 credits: rights, brand, polish | `65249bc` |
| 8 | About 7,000 credits: Dec 2 snapshot | `4fce60d` |
| 9 | Growth over three weeks (chart) | all commits |
| 10 | What we cut, and why | — |
| 11 | Lessons and what's next | — |
| 12 | Credits (from `AUTHORS.md`) | — |
| 13 | Appendix: snapshot commits and method | — |

## Credit levels are approximate

The repository does not record Copilot credit usage. All snapshot-to-credit mappings, including the final one, are approximate. They are matched to project milestones, not to billing. With billing dates, select the last commit before each threshold, verify what existed at each commit, update the milestones, slide narrative, metrics, chart markers and screenshots, then rebuild. Changing `MILESTONES` alone is not sufficient.

The NAS is the documented deployment target; the repository alone does not establish that it was deployed or that real alerts were received. The presentation describes implemented delivery capabilities rather than claiming a verified send.

## Rebuilding

The tools are not part of the application, and Python is used only here.

1. Install the tools: `pip install python-pptx matplotlib`.
2. Run `python presentation/tools/chart.py` to redraw `assets/growth-chart.png` from `tools/history.csv`.
3. Run `python presentation/tools/build.py` to write the deck. It reads `presentation/assets/` and the current logo in `src/assets/`.

A milestone slide shows an app screenshot from `assets/snap-<sha>-dash-stories.png`, then `-dash.png`, then `-signin.png`, whichever exists first.

## Screenshots of the old versions

`assets/snap-<sha>-*.png` (1440 × 900) were taken by building and running each snapshot commit against its own empty database. Other views (sign-in, settings, admin, and email) are there for extra slides. Each slide's speaker notes name the screenshots for that snapshot.

- **Stories are samples.** Most stories are titled "Sample: …" and link to example.org. Real GitHub Advisory Database items appear from `fdfa993` onward.
- **Sample excerpts.** At `65249bc` and `4fce60d`, three stories were given short sample excerpts so the excerpt feature shows. One of them was approved.
- **Emails are rendered previews, not real sends.**
  - There is no email image for `e2d7fe0`, because that commit had no email alerts yet.
  - The `d1c441e` email is the same as the `fdfa993` email.
  - The "sent by" line in the `4fce60d` email shows the hostname of the build machine.
- **The `e2d7fe0` logo shows as broken.** That commit's Content Security Policy blocked the inlined logo, so the screenshot shows how it looked then.
- **Changes made only to run the old versions:**
  - The breached-password check was stubbed out.
  - Two-factor codes were turned off at `e2d7fe0` and `fdfa993`.
  - A local proxy forwarded plain HTTP to the app over HTTPS.

None of these changes are in this repository.

`tools/history.csv` holds per-commit counts: lines of Go and TypeScript (`wc -l`), migrations, test files, and total files.
