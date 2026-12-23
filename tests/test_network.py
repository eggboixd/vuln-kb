"""Network analysis tests. The data checks need no database; the GDS checks recompute every
result in plain Python and are skipped when the knowledge base or GDS is not available."""
import json, unittest
from vulnkb.fetch import DATA

LINKS = json.loads((DATA / "network.json").read_text(encoding="utf-8"))["links"]
ASSETS = {a["id"]: a for a in json.loads((DATA / "assets.json").read_text(encoding="utf-8"))}


class NetworkData(unittest.TestCase):
    def test_links_join_known_servers_once(self):
        pairs = [(l["from"], l["to"]) for l in LINKS]
        self.assertEqual(len(pairs), len(set(pairs)))
        for a, b in pairs:
            self.assertIn(a, ASSETS); self.assertIn(b, ASSETS); self.assertNotEqual(a, b)

    def test_links_respect_the_server_descriptions(self):
        self.assertFalse([l for l in LINKS if "lab-01" in (l["from"], l["to"])])          # isolated lab
        self.assertEqual({l["from"] for l in LINKS if l["to"] == "ci-01"}, {"vpn-01"})     # VPN only


def walk(edges, start, without=None):
    """Reachable nodes from start, by hand."""
    seen, todo = set(), [start]
    while todo:
        n = todo.pop()
        if n not in seen and n != without:
            seen.add(n); todo += [b for a, b in edges if a == n]
    return seen


def simple_paths(edges, a, b, path=()):
    path = (*path, a)
    if a == b:
        yield path
    else:
        for (x, y) in edges:
            if x == a and y not in path:
                yield from simple_paths(edges, y, b, path)


class FixOrder(unittest.TestCase):
    """compare.py on a small network whose answers are easy to see: internet -> a -> b, internet -> c."""
    EDGES = [("internet", "a"), ("a", "b"), ("internet", "c")]

    def test_reach_and_best_order(self):
        from vulnkb.compare import best, reach
        self.assertEqual(reach(self.EDGES), {"a", "b", "c"})
        self.assertEqual(reach(self.EDGES, {"a"}), {"c"})
        self.assertEqual(best(self.EDGES, ["a", "b", "c"]), [3, 1, 0, 0])

    def test_curve_and_tie_breaks(self):
        import random
        from vulnkb.compare import curve
        good, crit = curve(self.EDGES, {"a": 3, "c": 2, "b": 1}, {"b"}, random.Random(1), 5)
        self.assertEqual((good, crit), ([3, 1, 0, 0], [1, 0, 0, 0]))
        tied = curve(self.EDGES, {"a": 0, "b": 0, "c": 0}, set(), random.Random(1), 6000)[0]
        self.assertAlmostEqual(tied[1], (1 + 2 + 2) / 3, 1)


class GdsAgreesWithPlainPython(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from vulnkb import kb, network
            kb.run("RETURN gds.version()")
            cls.rows = {s["id"]: s for s in network.analyse()}
            cls.shape = network.shape()
            cls.edges = {(l["a"], l["b"]): l["cost"] for l in network.links() if l["cost"] is not None}
        except Exception as e:
            raise unittest.SkipTest(f"no knowledge base with GDS: {e}")

    def best(self, a, b):
        """All cheapest paths from a to b, found by listing every simple path."""
        paths = [(sum(self.edges[e] for e in zip(p, p[1:])), p) for p in simple_paths(self.edges, a, b)]
        low = min((c for c, _ in paths), default=None)
        return low, [p for c, p in paths if c == low]

    def test_dijkstra(self):
        for s, r in self.rows.items():
            cost, paths = self.best("internet", s)
            self.assertEqual(r["attackCost"], cost, s)
            if cost is not None:
                self.assertIn(tuple(r["attackPath"]), paths)

    def test_betweenness(self):
        nodes = [*self.rows, "internet"]
        score = dict.fromkeys(nodes, 0.0)
        for a in nodes:
            for b in nodes:
                if a != b:
                    paths = self.best(a, b)[1]
                    for p in paths:
                        for n in p[1:-1]:
                            score[n] += 1 / len(paths)
        for s, r in self.rows.items():
            self.assertAlmostEqual(r["betweenness"], score[s], 2, s)

    def test_pagerank(self):
        nodes = [*self.rows, "internet"]
        out = {n: sum(1 / c for (a, _), c in self.edges.items() if a == n) for n in nodes}
        pr = dict.fromkeys(nodes, 0.0)
        for _ in range(200):
            pr = {n: (.15 if n == "internet" else 0) + .85 * sum(pr[a] / c / out[a] for (a, b), c in self.edges.items() if b == n)
                  for n in nodes}
        for s, r in self.rows.items():
            self.assertAlmostEqual(r["pageRank"], pr[s], 3, s)

    def test_components(self):
        both = [e for a, b in self.edges if a != "internet" for e in ((a, b), (b, a))]
        for s, r in self.rows.items():
            self.assertEqual({x for x, q in self.rows.items() if q["segment"] == r["segment"]}, walk(both, s), s)

    def test_cut_off(self):
        everything = walk(self.edges, "internet")
        for s, r in self.rows.items():
            self.assertEqual(set(r["cutsOff"]), everything - {s} - walk(self.edges, "internet", s), s)

    def test_degree(self):
        pairs = [(l["from"], l["to"]) for l in LINKS]
        self.assertEqual(self.shape["degree"], {s: sum(s in p for p in pairs) for s in self.rows})

    def test_jaccard(self):
        soft = {s: set(a["runs"]) for s, a in ASSETS.items()}
        want = {(a, b): round(len(soft[a] & soft[b]) / len(soft[a] | soft[b]), 4)
                for a in soft for b in soft if a < b and soft[a] & soft[b]}
        self.assertEqual({(r["a"], r["b"]): r["jaccard"] for r in self.shape["similar"]}, want)

    def test_louvain(self):
        """The reported modularity is right, and moving any one server to another group does not raise it."""
        pairs, deg = [(l["from"], l["to"]) for l in LINKS], self.shape["degree"]
        m = len(pairs)

        def modularity(group):
            inside = sum(group[a] == group[b] for a, b in pairs) / m
            return inside - sum((sum(d for s, d in deg.items() if group[s] == g) / (2 * m)) ** 2 for g in set(group.values()))

        group = {s: i for i, c in enumerate(self.shape["communities"]) for s in c}
        self.assertEqual(set(group), set(self.rows))
        score = modularity(group)
        self.assertAlmostEqual(self.shape["modularity"], score, 3)
        for s in group:
            for g in range(len(self.shape["communities"]) + 1):
                self.assertLessEqual(modularity(group | {s: g}), score + 1e-9, (s, g))


if __name__ == "__main__":
    unittest.main()
