"""Network analysis with Neo4j Graph Data Science (GDS). Run alone: python -m vulnkb.network

The rule base decides how urgent one finding is on one server. This module asks a different
question about the same graph: how could an attacker move between the servers, and which server
matters most on the way? It reads the conclusions of the rules and never changes a priority.
"""
import json
from . import kb
from .fetch import DATA

GRAPH, CUT, PLAIN, SOFTWARE = "vulnkb-net", "vulnkb-cut", "vulnkb-plain", "vulnkb-software"

# Cost of taking over a server, from its easiest finding. Lower is easier for the attacker.
STEP_COST = """
    MATCH (a:Asset)
    CALL (a) { MATCH (a)<-[:onAsset]-(f) RETURN f }
    CALL (f) { MATCH (f)-[:ofVulnerability]->(v) RETURN v }
    CALL (f) { MATCH (f)-[:hasDecision]->(d) RETURN d }
    WITH a, v, CASE
        WHEN v.AV <> 'N' THEN null
        WHEN v.inKEV AND d.automatable = 'yes' AND d.impact = 'total' THEN 1
        WHEN v.inKEV AND v.PR = 'N' AND v.UI = 'N' THEN 2
        ELSE 3 END AS cost
    ORDER BY cost, v.cvss DESC, v.id
    WITH a, collect(CASE WHEN cost IS NULL THEN null ELSE {cost: cost, cve: v.id} END)[0] AS best
    SET a.stepCost = best.cost, a.stepCve = best.cve"""


def load_links():
    """Create the entry point and the simulated links between servers."""
    links = json.loads((DATA / "network.json").read_text(encoding="utf-8"))["links"]
    kb.run("MERGE (:EntryPoint {id: 'internet'})")
    made = kb.run("""UNWIND $rows AS r MATCH (a:Asset {id: r.from}), (b:Asset {id: r.to})
                     MERGE (a)-[l:canReach]->(b) SET l.service = r.service, l.reason = r.reason
                     RETURN count(l) AS n""", rows=links)[0]["n"]
    if made != len(links):
        raise ValueError("network.json names a server that is not in assets.json")


def _drop(*names):
    for n in names:
        kb.run("CALL gds.graph.drop($n, false) YIELD graphName RETURN graphName", n=n)


def project():
    """Refresh costs and internet links from the current decisions, then load the graph into GDS."""
    kb.run(STEP_COST)
    kb.run("MATCH (:EntryPoint)-[l:canReach]->() DELETE l")
    kb.run("""MATCH (e:EntryPoint), (a:Asset)
              WHERE EXISTS { (a)<-[:onAsset]-()-[:hasDecision]->(:Decision {exposure: 'High'}) }
              CREATE (e)-[:canReach {service: 'internet', reason: 'The rules inferred exposure = High.'}]->(a)""")
    kb.run("MATCH ()-[l:canReach]->(b:Asset) SET l.cost = b.stepCost, l.ease = 1.0 / b.stepCost")
    _drop(GRAPH, CUT)
    kb.run("""MATCH (s) WHERE s:Asset OR s:EntryPoint
              OPTIONAL MATCH (s)-[l:canReach]->(t) WHERE l.cost IS NOT NULL
              RETURN gds.graph.project($g, s, t, {sourceNodeLabels: labels(s), targetNodeLabels: labels(t),
                     relationshipType: 'canReach', relationshipProperties: l{.cost, .ease}})""", g=GRAPH)


def analyse():
    """Run the GDS algorithms and store the results on the servers."""
    project()
    try:
        # 1. Dijkstra: the cheapest attack path from the internet to every server
        kb.run("MATCH (a:Asset) REMOVE a.attackCost, a.attackPath")
        kb.run("""MATCH (e:EntryPoint)
                  CALL gds.allShortestPaths.dijkstra.stream($g, {sourceNode: e, relationshipWeightProperty: 'cost'})
                  YIELD targetNode, totalCost, nodeIds
                  WITH gds.util.asNode(targetNode) AS a, totalCost, [n IN nodeIds | gds.util.asNode(n).id] AS path
                  WHERE a:Asset SET a.attackCost = totalCost, a.attackPath = path""", g=GRAPH)
        # 2. Betweenness centrality: how often a server is a stepping stone
        kb.run("""CALL gds.betweenness.stream($g, {relationshipWeightProperty: 'cost'}) YIELD nodeId, score
                  WITH gds.util.asNode(nodeId) AS a, score WHERE a:Asset SET a.betweenness = round(score, 3)""", g=GRAPH)
        # 3. Personalised PageRank: where an attack that starts on the internet tends to arrive
        kb.run("""MATCH (e:EntryPoint)
                  CALL gds.pageRank.stream($g, {sourceNodes: [e], relationshipWeightProperty: 'ease',
                                                maxIterations: 100, tolerance: 1e-9}) YIELD nodeId, score
                  WITH gds.util.asNode(nodeId) AS a, score WHERE a:Asset SET a.pageRank = round(score, 4)""", g=GRAPH)
        # 4. Weakly connected components: which servers share a network, leaving the internet out
        kb.run("""CALL gds.wcc.stream($g, {nodeLabels: ['Asset']}) YIELD nodeId, componentId
                  WITH componentId, collect(gds.util.asNode(nodeId)) AS members
                  WITH members ORDER BY size(members) DESC, members[0].id
                  WITH collect(members) AS parts UNWIND range(0, size(parts) - 1) AS i
                  UNWIND parts[i] AS a SET a.segment = i + 1""", g=GRAPH)
        # 5. BFS with one server removed: what an attacker can no longer reach once it is fixed
        everything = {r["id"] for r in kb.run("MATCH (a:Asset) WHERE a.attackCost IS NOT NULL RETURN a.id AS id")}
        for r in kb.run("MATCH (a:Asset) RETURN a.id AS id ORDER BY id"):
            cut = sorted(everything - {r["id"]} - _reach_without(r["id"]))
            kb.run("MATCH (a:Asset {id: $id}) SET a.cutsOff = $cut", id=r["id"], cut=cut)
    finally:
        _drop(GRAPH, CUT)
    return servers()


def shape():
    """Three more algorithms that describe the network. Read only: nothing is stored on the servers."""
    _drop(PLAIN, SOFTWARE)
    try:
        kb.run("CALL gds.graph.project($g, 'Asset', {canReach: {orientation: 'UNDIRECTED'}}) YIELD graphName RETURN graphName", g=PLAIN)
        kb.run("CALL gds.graph.project($g, ['Asset', 'Product'], 'runs') YIELD graphName RETURN graphName", g=SOFTWARE)
        # Louvain: groups of servers with many links inside the group. One thread, so a re-run gives the same groups.
        groups = kb.run("""CALL gds.louvain.stream($g, {concurrency: 1}) YIELD nodeId, communityId
                           WITH communityId, gds.util.asNode(nodeId).id AS id ORDER BY id
                           WITH communityId, collect(id) AS members
                           RETURN members ORDER BY size(members) DESC, members[0]""", g=PLAIN)
        modularity = kb.run("CALL gds.louvain.stats($g, {concurrency: 1}) YIELD modularity RETURN modularity", g=PLAIN)[0][0]
        # Degree centrality: number of direct links, in either direction
        degree = kb.run("""CALL gds.degree.stream($g) YIELD nodeId, score
                           RETURN gds.util.asNode(nodeId).id AS id, toInteger(score) AS n ORDER BY n DESC, id""", g=PLAIN)
        # Jaccard similarity: software two servers share, divided by all software on either
        similar = kb.run("""CALL gds.nodeSimilarity.stream($g, {topK: 13}) YIELD node1, node2, similarity
                            WITH gds.util.asNode(node1).id AS a, gds.util.asNode(node2).id AS b, similarity WHERE a < b
                            RETURN a, b, round(similarity, 4) AS jaccard ORDER BY jaccard DESC, a, b""", g=SOFTWARE)
        return {"communities": [r["members"] for r in groups], "modularity": round(modularity, 4),
                "degree": {r["id"]: r["n"] for r in degree}, "similar": [dict(r) for r in similar]}
    finally:
        _drop(PLAIN, SOFTWARE)


def _reach_without(asset):
    _drop(CUT)
    kb.run("""MATCH (s) WHERE (s:Asset AND s.id <> $id) OR s:EntryPoint
              OPTIONAL MATCH (s)-[l:canReach]->(t) WHERE l.cost IS NOT NULL AND t.id <> $id
              RETURN gds.graph.project($g, s, t)""", id=asset, g=CUT)
    rows = kb.run("""MATCH (e:EntryPoint) CALL gds.bfs.stream($g, {sourceNode: e}) YIELD nodeIds
                     UNWIND nodeIds AS n RETURN gds.util.asNode(n).id AS id""", g=CUT)
    return {r["id"] for r in rows}


def servers():
    """Stored results, most important stepping stone first."""
    return [dict(r) for r in kb.run("""
        MATCH (a:Asset)
        RETURN a.id AS id, a.name AS name, a.criticality AS criticality, a.stepCost AS stepCost, a.stepCve AS stepCve,
               a.attackCost AS attackCost, a.attackPath AS attackPath, a.betweenness AS betweenness,
               a.pageRank AS pageRank, a.segment AS segment, a.cutsOff AS cutsOff,
               COUNT { (a)<-[:onAsset]-()-[:hasDecision]->({priority: 'P1'}) } AS p1
        ORDER BY betweenness DESC, pageRank DESC, id""")]


def links():
    return [dict(r) for r in kb.run("MATCH (a)-[l:canReach]->(b) RETURN a.id AS a, b.id AS b, l.service AS service, "
                                    "l.reason AS reason, l.cost AS cost ORDER BY a, b")]


if __name__ == "__main__":
    print("GDS", kb.run("RETURN gds.version() AS v")[0]["v"])
    if not kb.run("MATCH (e:EntryPoint) RETURN e LIMIT 1"):
        load_links()
    print(f"{'server':10}{'crit':8}{'step':>5}{'cost':>6}{'betw':>7}{'PR':>8}{'seg':>5}{'P1':>4}  path / cuts off")
    result, extra = analyse(), shape()
    out = DATA.parent / "evaluation" / "network.json"
    out.write_text(json.dumps({"servers": result, "links": links(), "shape": extra}, indent=1), encoding="utf-8", newline="\n")
    for s in result:
        cost = "-" if s["attackCost"] is None else f"{s['attackCost']:.0f}"
        print(f"{s['id']:10}{s['criticality']:8}{s['stepCost'] or '-':>5}{cost:>6}{s['betweenness']:7.1f}{s['pageRank']:8.4f}"
              f"{s['segment']:5}{s['p1']:4}  {' > '.join(s['attackPath'] or ['not reachable'])} | {', '.join(s['cutsOff']) or '-'}")
    print("communities:", extra["communities"], "modularity", extra["modularity"])
    print("degree:", extra["degree"])
    print("similar software:", [(r["a"], r["b"], r["jaccard"]) for r in extra["similar"]])
