import csv, os, datetime as dt
HERE = os.path.dirname(os.path.abspath(__file__))
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, matplotlib.dates as md
rows=list(csv.DictReader(open(os.path.join(HERE, "history.csv"))))
d=[dt.datetime.fromisoformat(r["date"]).replace(tzinfo=None) for r in rows]
code=[int(r["go"])+int(r["ts"]) for r in rows]
mig=[int(r["mig"]) for r in rows]
INK="#1D1A3B"; IND="#2E2A8C"; DAWN="#F4B740"; MUTED="#4E4A6B"; RED="#A3142E"
fig,ax=plt.subplots(figsize=(12.5,5.6),dpi=200)
ax.step(d,code,where="post",color=IND,lw=3,label="Lines of Go + TypeScript")
ax.fill_between(d,code,step="post",color=IND,alpha=.08)
ax.set_ylabel("Lines of code",color=INK,fontsize=13); ax.set_ylim(0,18500)
ax2=ax.twinx(); ax2.step(d,mig,where="post",color=DAWN,lw=3,label="Database migrations"); ax2.set_ylim(0,37)
ax2.set_ylabel("Database migrations",color=INK,fontsize=13)
marks=[("ac7b67e","Start\n(specs only)"),("e2d7fe0","~1,000\ncredits"),("fdfa993","~2,000"),("d1c441e","~4,000"),("65249bc","~6,000"),("4fce60d","7,000\ncredits")]
idx={r["sha"]:i for i,r in enumerate(rows)}
for k,(sha,lab) in enumerate(marks):
    i=idx[sha]; ax.axvline(d[i],color=RED,ls=":",lw=1.4)
    off = 0 if sha!="d1c441e" else 1
    ax.annotate(lab,(d[i],code[i]),xytext=((-30 if sha=="fdfa993" else 0),22+off*34),textcoords="offset points",ha="center" if sha not in("fdfa993",) else "right",fontsize=11,color=RED,fontweight="bold",
                arrowprops=dict(arrowstyle="-",color=RED,lw=.8))
    ax.plot(d[i],code[i],"o",color=RED,ms=7,zorder=5)
ax.xaxis.set_major_locator(md.DayLocator(interval=2)); ax.xaxis.set_major_formatter(md.DateFormatter("%b %-d"))
for a in (ax,ax2):
    a.tick_params(colors=MUTED,labelsize=11)
    for s in ("top",): a.spines[s].set_visible(False)
ax.grid(axis="y",color="#D9D7E5"); ax.set_axisbelow(True)
h1,l1=ax.get_legend_handles_labels(); h2,l2=ax2.get_legend_handles_labels()
ax.legend(h1+h2,l1+l2,loc="upper left",frameon=False,fontsize=12)
fig.tight_layout(); fig.savefig(os.path.join(HERE, "..", "assets", "growth-chart.png"),transparent=False,facecolor="white")
