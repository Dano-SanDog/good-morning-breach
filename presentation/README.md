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
| 8 | 7,000 credits: where it is now | `4fce60d` |
| 9 | Growth over three weeks (chart) | all commits |
| 10 | What we cut, and why | — |
| 11 | Lessons and what's next | — |
| 12 | Credits (from `AUTHORS.md`) | — |
| 13 | Appendix: snapshot commits and method | — |

## Credit levels are approximate

The repository does not record Copilot credit usage. The snapshots are matched to project milestones, not to billing. If your Copilot billing shows the date you crossed each threshold, use the last commit before that date. Change `MILESTONES` in `tools/build.py` and rebuild.

## Rebuilding

The tools are not part of the application, and Python is used only here.

1. Install the tools: `pip install python-pptx matplotlib`.
2. Run `python presentation/tools/chart.py` to redraw `assets/growth-chart.png` from `tools/history.csv`.
3. Run `python presentation/tools/build.py` to write the deck. It reads `presentation/assets/` and the current logo in `src/assets/`.

A milestone slide shows an app screenshot when `assets/snap-<sha>-dash.png` exists. Otherwise its bullets span the full slide.

`tools/history.csv` holds per-commit counts: lines of Go and TypeScript (`wc -l`), migrations, test files, and total files.
