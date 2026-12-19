"""Pick the CVEs for the knowledge base and split them into development / held-out.

Sampling is random with a fixed seed. KEV entries are rare, so each product takes
up to 4 KEV and 6 non-KEV CVEs; every stratum is then halved. The split is by CVE,
so no CVE appears on both sides. Labels are not looked at here.
Writes data/vulnerabilities.json (facts) and data/reference/labels.json (CISA labels).
"""
import json, random
from .fetch import DATA, PRODUCTS


def main():
    doc = json.loads((DATA / "pool.json").read_text(encoding="utf-8"))
    rng = random.Random(2026)
    facts, labels = [], {}
    for product in PRODUCTS:
        for kev, n in ((True, 4), (False, 6)):
            rows = sorted((c for c in doc["cves"] if c["product"] == product and c["inKEV"] == kev),
                          key=lambda c: c["id"])
            rows = rng.sample(rows, min(n, len(rows)))
            offset = rng.randint(0, 1)          # who gets the odd one
            for i, c in enumerate(rows):
                c = dict(c)
                labels[c["id"]] = c.pop("ssvc")
                c["split"] = "dev" if (i + offset) % 2 == 0 else "heldout"
                facts.append(c)
    (DATA / "vulnerabilities.json").write_text(json.dumps(
        {"retrieved": doc["retrieved"], "kevVersion": doc["kevVersion"], "cves": facts},
        indent=1, ensure_ascii=False), encoding="utf-8")
    (DATA / "reference" / "labels.json").write_text(json.dumps(labels, indent=1), encoding="utf-8")
    for s in ("dev", "heldout"):
        print(s, sum(c["split"] == s for c in facts), "kev", sum(c["split"] == s and c["inKEV"] for c in facts))


if __name__ == "__main__":
    main()
