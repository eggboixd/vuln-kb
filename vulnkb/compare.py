"""Which fixing order protects the network fastest? Run: python -m vulnkb.compare

Servers are fixed one at a time in the order each method gives. After every fix we count the
servers an attacker can still reach from the internet. A fixed server is removed from the network.
Ties are averaged over random tie-breaks. 'random' and 'best' are the reference points.
"""
import json, random
from itertools import combinations
from . import kb, network
from .fetch import DATA

DRAWS, VARIANTS, SEED = 2000, 300, 2026
METHODS = {"betweenness": "Betweenness (GDS)", "pageRank": "PageRank (GDS)", "attackCost": "Attack cost, nearest first (GDS)",
           "cutsOff": "Servers cut off (GDS)", "p1": "Number of P1 findings (rules)", "cvss": "Highest CVSS score", "random": "Random order"}


def reach(edges, removed=()):
    out = {}
    for a, b in edges:
        out.setdefault(a, []).append(b)
    seen, todo = set(), ["internet"]
    while todo:
        n = todo.pop()
        if n not in seen and n not in removed:
            seen.add(n); todo += out.get(n, [])
    return seen - {"internet"}


def curve(edges, score, high, rng, draws):
    """Mean servers (and high-criticality servers) still reachable after 0, 1, 2 ... fixes."""
    n, memo = len(score), {}
    total, crit = [0] * (n + 1), [0] * (n + 1)
    for _ in range(draws):
        order = sorted(score, key=lambda s: (-score[s], rng.random()))
        for k in range(n + 1):
            key = frozenset(order[:k])
            if key not in memo:
                r = reach(edges, key); memo[key] = (len(r), len(r & high))
            total[k] += memo[key][0]; crit[k] += memo[key][1]
    return [t / draws for t in total], [c / draws for c in crit]


def best(edges, ids):
    """Fewest reachable servers for every number of fixes, by trying every set of servers."""
    return [min(len(reach(edges, c)) for c in combinations(ids, k)) for k in range(len(ids) + 1)]


def mean(c):
    """Mean over all fixes after the start: lower is better."""
    return sum(c[1:]) / (len(c) - 1)


def python_scores(edges, cost, ids):
    """The four GDS measures in plain Python, for networks that are not in the database."""
    nodes = [*ids, "internet"]; out = {n: [b for a, b in edges if a == n] for n in nodes}
    dist, count = {}, {}
    for s in nodes:
        d, c, left = {s: 0}, {s: 1}, set(nodes)
        while left & d.keys():
            n = min(left & d.keys(), key=d.get); left.remove(n)
            for m in out[n]:
                new = d[n] + cost[m]
                if new < d.get(m, 1e9): d[m], c[m] = new, c[n]
                elif new == d[m] and m in left: c[m] += c[n]
        dist[s], count[s] = d, c
    betw = {v: sum(count[s][v] * count[v][t] / count[s][t] for s in nodes if s != v and v in dist[s]
                   for t in dist[s] if t not in (s, v) and t in dist[v] and dist[s][v] + dist[v][t] == dist[s][t]) for v in ids}
    pr = dict.fromkeys(nodes, 0.0)
    for _ in range(100):
        new = {n: .15 * (n == "internet") for n in nodes}
        for a in nodes:
            w = sum(1 / cost[b] for b in out[a])
            for b in out[a]: new[b] += .85 * pr[a] / cost[b] / w
        pr = new
    full = reach(edges)
    return {"betweenness": {i: round(betw[i], 3) for i in ids}, "pageRank": {i: round(pr[i], 4) for i in ids},
            "attackCost": {i: -dist["internet"].get(i, 99) for i in ids},
            "cutsOff": {i: len(full - {i} - reach(edges, {i})) for i in ids}}


def altered(links, ids, rng):
    """Remove each link between servers with probability 0.2 and add the same number at random."""
    keep = [l for l in links if l[0] == "internet" or rng.random() >= .2]
    free = [(a, b) for a in ids for b in ids if a != b and (a, b) not in links]
    return keep + rng.sample(free, len(links) - len(keep))


def main():
    servers = network.analyse()
    ids = sorted(s["id"] for s in servers)
    links = [(l["a"], l["b"]) for l in network.links() if l["cost"] is not None]
    cost = {s["id"]: s["stepCost"] for s in servers}
    high = {s["id"] for s in servers if s["criticality"] == "high"}
    cvss = {r["id"]: r["c"] for r in kb.run("MATCH (a:Asset)<-[:onAsset]-()-[:ofVulnerability]->(v) RETURN a.id AS id, max(v.cvss) AS c")}
    fixed = {"p1": {s["id"]: s["p1"] for s in servers}, "cvss": {i: cvss.get(i, 0) for i in ids}, "random": dict.fromkeys(ids, 0)}
    gds = {"betweenness": {s["id"]: s["betweenness"] for s in servers}, "pageRank": {s["id"]: s["pageRank"] for s in servers},
           "attackCost": {s["id"]: -(s["attackCost"] if s["attackCost"] is not None else 99) for s in servers},
           "cutsOff": {s["id"]: len(s["cutsOff"]) for s in servers}}
    check = python_scores(links, cost, ids)
    for m in gds:
        assert all(abs(gds[m][i] - check[m][i]) < .002 for i in ids), f"{m}: GDS and Python disagree"

    rng, result = random.Random(SEED), {}
    for m, s in {**gds, **fixed}.items():
        c, h = curve(links, s, high, rng, DRAWS)
        result[m] = {"name": METHODS[m], "curve": c, "high": h, "mean": mean(c), "mean_high": mean(h), "variants": []}
    ideal = best(links, ids)

    for _ in range(VARIANTS):
        net = altered(links, ids, rng)
        for m, s in {**python_scores(net, cost, ids), **fixed}.items():
            result[m]["variants"].append(mean(curve(net, s, high, rng, 40)[0]))
    for m, r in result.items():
        v = r["variants"]
        r["variant_mean"] = sum(v) / len(v)
        # share of altered networks in which this order is strictly better than each other order
        r["beats"] = {o: sum(a < b - 1e-9 for a, b in zip(v, q["variants"])) / len(v) for o, q in result.items() if o != m}
    for r in result.values():
        del r["variants"]
    out = {"best": {"curve": ideal, "mean": mean(ideal)}, "variants": VARIANTS, "methods": result}
    (DATA.parent / "evaluation" / "fix_order.json").write_text(json.dumps(out, indent=1), encoding="utf-8", newline="\n")
    print(f"{'method':36}{'1 fix':>7}{'3':>7}{'5':>7}{'mean':>7}{'high':>7}{'altered':>9}")
    for r in sorted(result.values(), key=lambda r: r["mean"]):
        c = r["curve"]; print(f"{r['name']:36}{c[1]:7.1f}{c[3]:7.1f}{c[5]:7.1f}{r['mean']:7.2f}{r['mean_high']:7.2f}{r['variant_mean']:9.2f}")
    print(f"{'Best possible':36}{ideal[1]:7.1f}{ideal[3]:7.1f}{ideal[5]:7.1f}{mean(ideal):7.2f}   start {ideal[0]}")
    for m, r in result.items():
        print(f"{m:12} better than:", ", ".join(f"{o} {x:.0%}" for o, x in r["beats"].items()))


if __name__ == "__main__":
    main()
