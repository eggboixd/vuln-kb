"""Second check from the proposal: team members label the test cases by hand.

  python -m vulnkb.labelling sheet    write evaluation/label_sheet.csv (no answers shown)
  python -m vulnkb.labelling score    compare the filled columns with Cohen's kappa

Each member fills one column with P1-P4 on their own, without opening VulnKB.
"""
import csv, io, json, sys
from itertools import combinations
from .evaluate import OUT, P, kappa
from .fetch import DATA

SHEET = OUT / "label_sheet.csv"
MEMBERS = ["member_1", "member_2", "member_3", "member_4"]


def rows(path):
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:              # Excel on Windows may save as ANSI
        text = raw.decode("cp1252", "replace")
    first = text.splitlines()[0]            # some regional Excel settings use ";"
    sep = ";" if first.count(";") > first.count(",") else ","
    return list(csv.DictReader(io.StringIO(text, newline=""), delimiter=sep))


def sheet():
    if SHEET.exists():
        sys.exit(f"{SHEET} already exists. Move it first, so no labels are lost.")
    vulns = {v["id"]: v for v in json.loads((DATA / "vulnerabilities.json").read_text(encoding="utf-8"))["cves"]}
    assets = {a["id"]: a for a in json.loads((DATA / "assets.json").read_text(encoding="utf-8"))}
    out = []
    for r in rows(OUT / "cases.csv"):
        v, a = vulns[r["cve"]], assets[r["asset"]]
        out.append({"case": r["case"], "product": v["product"], "description": v["description"], "cvss": v["cvss"],
                    "vector": v["vector"], "known_exploited": "yes" if v["inKEV"] else "no",
                    "server": a["name"], "server_context": a["note"], "criticality": a["criticality"],
                    **dict.fromkeys(MEMBERS, "")})
    with open(SHEET, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, out[0].keys()); w.writeheader(); w.writerows(out)
    print("wrote", SHEET)


def score():
    labels = rows(SHEET)
    for other in ("vulnkb", "reference"):
        answer = {r["case"]: r[other] for r in rows(OUT / "cases.csv")}
        for r in labels:
            r[other] = answer[r["case"]]
    who = [m for m in MEMBERS if any(r[m].strip() for r in labels)]
    if not who:
        sys.exit("No labels yet. Fill the member columns with P1, P2, P3 or P4.")
    for a, b in combinations(who + ["vulnkb", "reference"], 2):
        pairs = [(r[a].strip().upper(), r[b].strip().upper()) for r in labels]
        pairs = [p for p in pairs if p[0] in P and p[1] in P]
        if pairs:
            x, y = map(list, zip(*pairs))
            print(f"{a:10} {b:10} n={len(x):3} agreement={sum(i == j for i, j in pairs) / len(x):.1%} kappa={kappa(x, y):.2f}")


if __name__ == "__main__":
    {"sheet": sheet, "score": score}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
