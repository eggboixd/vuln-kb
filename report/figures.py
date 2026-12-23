"""Draw the report figures: ontology diagram and agreement chart."""
import json
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = Path(__file__).resolve().parent
plt.rcParams["font.family"] = "Times New Roman"

fig, ax = plt.subplots(figsize=(9, 4))
W, H = 2.45, .56
BOX = {"Weakness": (0, 4.2), "Vulnerability": (4.0, 4.2), "RemediationMethod": (8.0, 4.2),
       "Product": (0, 2.8), "Finding": (4.0, 2.8), "Decision": (8.0, 2.8), "Control": (12.0, 2.8),
       "Asset": (4.0, 1.4), "Rule": (8.0, 1.4), "Source": (12.0, 1.4), "Condition": (12.0, .3), "EntryPoint": (0, .3)}
COLOR = {"Finding": "#fde9c9", "Decision": "#fde9c9", "Rule": "#dcebf8", "Condition": "#dcebf8", "Source": "#dcebf8"}
for n, (x, y) in BOX.items():
    ax.add_patch(FancyBboxPatch((x - W/2, y - H/2), W, H, boxstyle="round,pad=0.02", fc=COLOR.get(n, "#eef1f4"), ec="#333", lw=.9))
    ax.text(x, y, n, ha="center", va="center", fontsize=9.5)


def link(name, p, q, dx=0.0, dy=.16, ha="center"):
    ax.annotate("", q, p, arrowprops=dict(arrowstyle="-|>", color="#444", lw=.9, shrinkA=0, shrinkB=0))
    ax.text((p[0] + q[0]) / 2 + dx, (p[1] + q[1]) / 2 + dy, name, ha=ha, va="center", fontsize=8.5, style="italic", color="#333")


def side(n, sx, sy):
    return BOX[n][0] + sx * (W / 2 + .03), BOX[n][1] + sy * (H / 2 + .03)


link("hasWeakness", side("Vulnerability", -1, 0), side("Weakness", 1, 0))
link("addresses", side("RemediationMethod", -1, 0), side("Vulnerability", 1, 0))
link("affects", side("Vulnerability", -1, -.8), side("Product", 1, .8), -.1, .2, "right")
link("runs", side("Asset", -1, .5), side("Product", 1, -.8), -.1, -.2, "right")
link("ofVulnerability", side("Finding", 0, 1), side("Vulnerability", 0, -1), .1, 0, "left")
link("onAsset", side("Finding", 0, -1), side("Asset", 0, 1), .1, 0, "left")
link("hasDecision", side("Finding", 1, 0), side("Decision", -1, 0))
link("usesMethod", side("Decision", 0, 1), side("RemediationMethod", 0, -1), .1, 0, "left")
link("firedRule", side("Decision", 0, -1), side("Rule", 0, 1), .1, 0, "left")
link("recommends", side("Decision", 1, 0), side("Control", -1, 0))
link("cites", side("Rule", 1, 0), side("Source", -1, 0))
link("hasCondition", side("Rule", 1, -.8), side("Condition", -1, 0), -.15, -.2, "right")
link("canReach", side("EntryPoint", 1, .5), side("Asset", -1, -.8), .1, -.2, "left")
ax.annotate("", (BOX["Asset"][0] - .5, 1.4 - H/2 - .03), (BOX["Asset"][0] + .5, 1.4 - H/2 - .03),
            arrowprops=dict(arrowstyle="-|>", color="#444", lw=.9, shrinkA=0, shrinkB=0, connectionstyle="arc3,rad=-.9"))
ax.text(BOX["Asset"][0] + .75, .72, "canReach", fontsize=8.5, style="italic", color="#333", va="center")
ax.set_xlim(-1.3, 13.3); ax.set_ylim(-.1, 4.6); ax.set_aspect("equal"); ax.axis("off")
fig.savefig(HERE / "img" / "ontology.png", dpi=220, bbox_inches="tight")

r = json.loads((HERE.parent / "evaluation" / "results.json").read_text())["against_bod"]
fo = json.loads((HERE.parent / "evaluation" / "fix_order.json").read_text(encoding="utf-8"))
fig, ax = plt.subplots(figsize=(7.2, 3.3))
for k, n, c, ls, m in [("attackCost", "Attack cost (GDS)", "#0b5cad", "-", "o"), ("betweenness", "Betweenness (GDS)", "#d97706", "-", "s"),
                       ("cutsOff", "Servers cut off (GDS)", "#2f855a", "-", "^"), ("pageRank", "PageRank (GDS)", "#7b4fa3", "-", "D"),
                       ("cvss", "Highest CVSS", "#444", "--", None), ("p1", "Number of P1 findings", "#a4161a", "--", None), ("random", "Random", "#999", ":", None)]:
    ax.plot(fo["methods"][k]["curve"], color=c, ls=ls, marker=m, ms=3.5, lw=1.5, label=n)
ax.plot(fo["best"]["curve"], color="black", lw=.9, label="Best possible")
ax.set_xlabel("Servers fixed", fontsize=11); ax.set_ylabel("Servers still reachable", fontsize=11)
ax.set_xlim(0, 14); ax.set_ylim(0, 13.4); ax.set_xticks(range(0, 15, 2)); ax.legend(frameon=False, fontsize=9.5)
ax.spines[["top", "right"]].set_visible(False)
fig.savefig(HERE / "img" / "fixorder.png", dpi=220, bbox_inches="tight")

BARS = [("attackCost", "Easiest to attack first (Dijkstra)"), ("betweenness", "Main stepping stones first (betweenness)"),
        ("cutsOff", "Cuts off the most servers first (BFS)"), ("pageRank", "Where attacks tend to arrive first (PageRank)"),
        ("cvss", "Highest CVSS score first"), ("random", "Random order"), ("p1", "Most P1 findings first")]
fig, ax = plt.subplots(figsize=(7.2, 2.6))
for i, (k, n) in enumerate(BARS):
    v = fo["methods"][k]["mean"]
    ax.barh(i, v, color="#0b5cad" if i == 0 else "#8fb8de" if i < 4 else "#bfc5cc", height=.68)
    ax.text(v + .06, i, f"{v:.1f}", va="center", fontsize=11, fontweight="bold")
ax.set_yticks(range(len(BARS)), [n for _, n in BARS], fontsize=11); ax.invert_yaxis(); ax.set_xlim(0, 6)
ax.xaxis.set_visible(False); ax.tick_params(left=False); ax.spines[["top", "right", "bottom", "left"]].set_visible(False)
fig.savefig(HERE / "img" / "fixbar.png", dpi=220, bbox_inches="tight")

names = [("cvss_only", "CVSS rating only"), ("no_context", "VulnKB without server context"),
         ("proposal_context", "VulnKB with proposal context (R1-R3)"), ("vulnkb", "VulnKB")]
fig, ax = plt.subplots(figsize=(7.2, 2.3))
for i, (k, n) in enumerate(names):
    v, (lo, hi) = r[k]["agreement"] * 100, [100 * c for c in r[k]["ci95"]]
    ax.barh(i, v, color="#0b5cad" if k == "vulnkb" else "#a9b6c4", height=.6)
    ax.errorbar(v, i, xerr=[[v - lo], [hi - v]], color="#222", capsize=3, lw=1)
    ax.text(1.5, i, f"{v:.1f}%", va="center", color="white" if k == "vulnkb" else "black", fontsize=11)
ax.axvline(80, color="#a4161a", ls="--", lw=1); ax.text(80, 3.5, "target 80%", color="#a4161a", ha="center", fontsize=10)
ax.set_yticks(range(4), [n for _, n in names], fontsize=11); ax.set_xlim(0, 100); ax.set_xlabel("Agreement with CISA BOD 26-04 (%), with 95% interval")
ax.spines[["top", "right"]].set_visible(False)
fig.savefig(HERE / "img" / "agreement.png", dpi=220, bbox_inches="tight")

# full ontology for the appendix: all 16 classes, with dashed "is a kind of" links
fig, ax = plt.subplots(figsize=(9, 4.4))
W, H = 2.45, .56
BOX = {"ExploitedVulnerability": (4, 5.6), "Patch": (8, 5.6), "Workaround": (12, 4.2),
       "Weakness": (0, 4.2), "Vulnerability": (4, 4.2), "RemediationMethod": (8, 4.2),
       "Product": (0, 2.8), "Finding": (4, 2.8), "Decision": (8, 2.8), "Control": (12, 2.8),
       "Asset": (4, 1.4), "Rule": (8, 1.4), "Source": (12, 1.4), "Condition": (12, 0), "EntryPoint": (0, 0), "NetworkNode": (4, 0)}
COLOR = {"Finding": "#fde9c9", "Decision": "#fde9c9", "Rule": "#dcebf8", "Condition": "#dcebf8", "Source": "#dcebf8"}
for n, (x, y) in BOX.items():
    w = 2.95 if n == "ExploitedVulnerability" else W
    ax.add_patch(FancyBboxPatch((x - w/2, y - H/2), w, H, boxstyle="round,pad=0.02", fc=COLOR.get(n, "#eef1f4"), ec="#333", lw=.9))
    ax.text(x, y, n, ha="center", va="center", fontsize=9.5)
rel = isa = 0
def link(name, p, q, dx=0.0, dy=.16, ha="center"):
    global rel; rel += 1
    ax.annotate("", q, p, arrowprops=dict(arrowstyle="-|>", color="#444", lw=.9, shrinkA=0, shrinkB=0))
    ax.text((p[0]+q[0])/2+dx, (p[1]+q[1])/2+dy, name, ha=ha, va="center", fontsize=8.5, style="italic", color="#333")
def dashed(p, q):
    d = ((q[0]-p[0])**2 + (q[1]-p[1])**2) ** .5; u = ((q[0]-p[0])/d, (q[1]-p[1])/d)
    b = (q[0]-.2*u[0], q[1]-.2*u[1])
    ax.plot([p[0], b[0]], [p[1], b[1]], color="#0b5cad", lw=1.1, ls=(0, (4, 2.5)))
    ax.add_patch(plt.Polygon([q, (b[0]-.1*u[1], b[1]+.1*u[0]), (b[0]+.1*u[1], b[1]-.1*u[0])], fc="white", ec="#0b5cad", lw=1.1, zorder=3))
def side(n, sx, sy): return BOX[n][0]+sx*(W/2+.03), BOX[n][1]+sy*(H/2+.03)
def sub(p, q):
    global isa; isa += 1; dashed(p, q)
link("hasWeakness", side("Vulnerability",-1,0), side("Weakness",1,0))
link("addresses", side("RemediationMethod",-1,0), side("Vulnerability",1,0))
link("affects", side("Vulnerability",-1,-.8), side("Product",1,.8), -.1, .2, "right")
link("runs", side("Asset",-1,.5), side("Product",1,-.8), -.1, -.2, "right")
link("ofVulnerability", side("Finding",0,1), side("Vulnerability",0,-1), .1, 0, "left")
link("onAsset", side("Finding",0,-1), side("Asset",0,1), .1, 0, "left")
link("hasDecision", side("Finding",1,0), side("Decision",-1,0))
link("usesMethod", side("Decision",0,1), side("RemediationMethod",0,-1), .1, 0, "left")
link("firedRule", side("Decision",0,-1), side("Rule",0,1), .1, 0, "left")
link("recommends", side("Decision",1,0), side("Control",-1,0))
link("cites", side("Rule",1,0), side("Source",-1,0))
link("hasCondition", side("Rule",1,-.8), side("Condition",-1,.5), -.15, -.2, "right")
x = BOX["NetworkNode"][0] + W/2 + .03; rel += 1
ax.annotate("", (x, -.17), (x, .17), arrowprops=dict(arrowstyle="-|>", color="#444", lw=.9, shrinkA=0, shrinkB=0, connectionstyle="arc3,rad=-2.2"))
ax.text(x + .55, 0, "canReach", fontsize=8.5, style="italic", color="#333", va="center")
sub(side("ExploitedVulnerability",0,-1), side("Vulnerability",0,1))
sub(side("Patch",0,-1), side("RemediationMethod",0,1))
sub(side("Workaround",-1,0), side("RemediationMethod",1,0))
sub(side("Asset",0,-1), side("NetworkNode",0,1))
sub(side("EntryPoint",1,0), side("NetworkNode",-1,0))
ax.annotate("", (-.4, 5.76), (-1.2, 5.76), arrowprops=dict(arrowstyle="-|>", color="#444", lw=.9, shrinkA=0, shrinkB=0))
ax.text(-.25, 5.76, "relation (13)", va="center", fontsize=8.5)
dashed((-1.2, 5.4), (-.4, 5.4)); ax.text(-.25, 5.4, "is a kind of (5)", va="center", fontsize=8.5)
ax.set_xlim(-1.3, 13.3); ax.set_ylim(-.4, 6); ax.set_aspect("equal"); ax.axis("off")
assert (len(BOX), rel, isa) == (16, 13, 5)
fig.savefig(HERE / "img" / "ontology_full.png", dpi=220, bbox_inches="tight")
