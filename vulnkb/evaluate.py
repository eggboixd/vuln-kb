"""Evaluate VulnKB against the reference priorities.

  python -m vulnkb.evaluate dev       development cases (used while writing rules)
  python -m vulnkb.evaluate heldout   final test; writes evaluation/
"""
import csv, json, random, sys
from collections import Counter
from math import comb
from pathlib import Path
from . import kb, reference
from .engine import infer

OUT = Path(__file__).resolve().parent.parent / "evaluation"
P = ["P1", "P2", "P3", "P4"]
CVSS_ONLY = {"Critical": "P1", "High": "P2", "Medium": "P3", "Low": "P4"}


def kappa(a, b, weighted=False):
    """Cohen's kappa; linear weights give partial credit to near misses."""
    n = len(a)
    w = lambda i, j: abs(P.index(i) - P.index(j)) / 3 if weighted else float(i != j)
    ca, cb = Counter(a), Counter(b)
    seen = sum(w(x, y) for x, y in zip(a, b)) / n
    chance = sum(ca[i] * cb[j] * w(i, j) for i in P for j in P) / n ** 2
    return 1 - seen / chance if chance else 1.0


def macro_f1(ref, got):
    f = []
    for c in P:
        tp = sum(r == g == c for r, g in zip(ref, got))
        n = ref.count(c) + got.count(c)
        if ref.count(c):
            f.append(2 * tp / n)
    return sum(f) / len(f)


def interval(hits, rounds=10000):
    """95% bootstrap confidence interval for the agreement rate."""
    rng = random.Random(1)
    n = len(hits)
    s = sorted(sum(rng.choices(hits, k=n)) / n for _ in range(rounds))
    return [s[int(rounds * .025)], s[int(rounds * .975)]]


def mcnemar(a, b):
    """Exact two-sided McNemar test on two lists of hits."""
    x = sum(i and not j for i, j in zip(a, b))
    y = sum(j and not i for i, j in zip(a, b))
    n, k = x + y, min(x, y)
    return {"only_first": x, "only_second": y,
            "p": min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n) if n else 1.0}


def score(ref, got):
    hits = [r == g for r, g in zip(ref, got)]
    idx = [P.index(g) - P.index(r) for r, g in zip(ref, got)]
    return {"agreement": sum(hits) / len(hits), "correct": sum(hits), "n": len(hits), "ci95": interval(hits),
            "kappa": kappa(ref, got), "weighted_kappa": kappa(ref, got, True), "macro_f1": macro_f1(ref, got),
            "too_late": sum(d > 0 for d in idx), "too_early": sum(d < 0 for d in idx),
            "off_by_one_or_less": sum(abs(d) <= 1 for d in idx) / len(idx),
            "confusion": [[sum(r == i and g == j for r, g in zip(ref, got)) for j in P] for i in P]}


def choose(cases, split, limit=60):
    """One random asset per CVE, so test cases do not share a vulnerability."""
    rng = random.Random(7)
    by_cve = {}
    for c in cases:
        if c["vuln"]["split"] == split:
            by_cve.setdefault(c["vuln"]["id"], []).append(c)
    picked = [rng.choice(v) for _, v in sorted(by_cve.items())]
    return sorted(rng.sample(picked, min(limit, len(picked))), key=lambda c: c["id"])


def evaluate(split):
    rules = kb.rules()
    if not all(r["enabled"] for r in rules):
        sys.exit("Some rules are switched off in the graph. Reload with: python -m vulnkb.load")
    rows = []
    for c in choose(kb.cases(), split):
        wm = infer(c["facts"], rules)["facts"]
        blind = infer(c["facts"] | {"networkFacing": True, "ipType": "public", "accessLimit": "none", "criticality": "medium"}, rules)["facts"]
        # Asset context limited to the proposal: network-facing + IP type (its rules R1-R3)
        draft = infer(c["facts"] | {"publishedBy": "none", "accessLimit": "none"}, rules)["facts"]
        cve, asset = c["vuln"]["id"], c["asset"]["id"]
        lab = reference.LABELS[cve]
        exposed = reference.ASSETS[asset]["publiclyExposed"]
        row = {"case": c["id"], "cve": cve, "asset": asset, "cvss": c["vuln"]["cvss"], "in_kev": c["vuln"]["inKEV"],
               "reference": reference.bod(cve, c["vuln"]["inKEV"], asset), "vulnkb": wm["priority"],
               "cvss_only": CVSS_ONLY[wm["rating"]], "no_context": blind["priority"],
               "proposal_context": draft["priority"],
               "ssvc_deployer": reference.deployer(cve, asset)}
        causes = [name for name, bad in (
            ("exposure", (wm["exposure"] == "High") != exposed),
            ("automatable", wm["automatable"] != lab["automatable"]),
            ("impact", wm["impact"] != lab["technicalImpact"])) if bad]
        row["wrong_facts"] = " ".join(causes)
        rows.append(row)
    col = lambda k, rs=rows: [r[k] for r in rs]
    systems = ("vulnkb", "proposal_context", "no_context", "cvss_only")
    hit = lambda k: [r["reference"] == r[k] for r in rows]
    nonkev = [r for r in rows if not r["in_kev"]]
    n = len(rows)
    misses = [r for r in rows if r["reference"] != r["vulnkb"]]
    return rows, {
        "split": split, "n": n, "kev_cases": sum(col("in_kev")),
        "reference_mix": {p: col("reference").count(p) for p in P},
        "against_bod": {s: score(col("reference"), col(s)) for s in systems},
        "against_bod_non_kev": {s: score(col("reference", nonkev), col(s, nonkev)) for s in systems},
        "against_deployer": {s: score(col("ssvc_deployer"), col(s)) for s in systems},
        "mcnemar_vs_cvss_only": mcnemar(hit("vulnkb"), hit("cvss_only")),
        "mcnemar_vs_no_context": mcnemar(hit("vulnkb"), hit("no_context")),
        "derived_fact_accuracy": {f: 1 - sum(f in r["wrong_facts"].split() for r in rows) / n
                                  for f in ("exposure", "automatable", "impact")},
        "miss_causes": dict(Counter(r["wrong_facts"] or "rule policy" for r in misses)),
    }


def main():
    split = sys.argv[1] if len(sys.argv) > 1 else "dev"
    rows, res = evaluate(split)
    for s, v in res["against_bod"].items():
        print(f"{s:17} agreement {v['agreement']:.1%} ({v['correct']}/{v['n']}) CI {v['ci95'][0]:.0%}-{v['ci95'][1]:.0%} "
              f"kappa {v['kappa']:.2f} wkappa {v['weighted_kappa']:.2f} F1 {v['macro_f1']:.2f} "
              f"late {v['too_late']} early {v['too_early']}  | deployer {res['against_deployer'][s]['agreement']:.1%}"
              f" | non-KEV {res['against_bod_non_kev'][s]['agreement']:.1%}")
    print({k: res[k] for k in ("reference_mix", "kev_cases", "derived_fact_accuracy", "miss_causes",
                               "mcnemar_vs_cvss_only", "mcnemar_vs_no_context")})
    for r in rows:
        if r["reference"] != r["vulnkb"]:
            print(" ", r["case"], "ref", r["reference"], "got", r["vulnkb"], r["wrong_facts"])
    if split == "heldout":
        OUT.mkdir(exist_ok=True)
        (OUT / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
        with open(OUT / "cases.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, rows[0].keys()); w.writeheader(); w.writerows(rows)


if __name__ == "__main__":
    main()
