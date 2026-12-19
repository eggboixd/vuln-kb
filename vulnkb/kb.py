"""All access to the Neo4j knowledge base."""
import os
from neo4j import GraphDatabase
from .engine import infer

URI = os.environ.get("VULNKB_URI", "bolt://localhost:7689")
AUTH = (os.environ.get("VULNKB_USER", "neo4j"), os.environ.get("VULNKB_PASSWORD", "vulnkb-local"))
_driver = None


def run(cypher, **params):
    global _driver
    if _driver is None:
        _driver = GraphDatabase.driver(URI, auth=AUTH, notifications_min_severity="OFF")
    return _driver.execute_query(cypher, parameters_=params).records


def rules():
    """Read the rule base back from the graph, in authoring order."""
    rows = run("""
        MATCH (r:Rule)-[:cites]->(s:Source)
        OPTIONAL MATCH (r)-[h:hasCondition]->(c:Condition)
        WITH r, s, c, h ORDER BY r.position, h.order
        RETURN r{.*} AS rule, s{.*} AS source, collect(c{.attribute, .operator, .value}) AS conditions
        ORDER BY rule.position""")
    return [{**r["rule"], "source": r["source"]["id"], "conditions": r["conditions"]} for r in rows]


def sources():
    return {r["s"]["id"]: r["s"] for r in run("MATCH (s:Source) RETURN s{.*} AS s")}


def controls():
    return {r["c"]["id"]: r["c"] for r in run("MATCH (c:Control) RETURN c{.*} AS c")}


FACTS = """
    OPTIONAL MATCH (v)-[:hasWeakness]->(w:Weakness)
    WITH f, v, a, collect(DISTINCT w.id) AS cwe
    RETURN f.id AS id, v{.*} AS vuln, a{.*} AS asset, cwe,
           [(v)-[:affects]->(p) | p.name] AS products,
           [(m:RemediationMethod)-[:addresses]->(v) | m{.*, kind: CASE WHEN m:Patch THEN 'patch' ELSE 'workaround' END}] AS methods
    ORDER BY id"""


def to_facts(vuln, asset, cwe, methods):
    kinds = {m["kind"] for m in methods}
    facts = {k: vuln[k] for k in ("cvss", "AV", "AC", "PR", "UI", "C", "I", "A", "inKEV")}
    facts |= {k: asset[k] for k in ("networkFacing", "ipType", "hosting", "publishedBy", "accessLimit", "criticality")}
    return facts | {"cwe": cwe, "patchAvailable": "patch" in kinds, "workaroundAvailable": "workaround" in kinds}


def _case(r):
    c = dict(r)
    c["facts"] = to_facts(c["vuln"], c["asset"], c["cwe"], c["methods"])
    return c


def cases():
    """Every finding with its facts."""
    return [_case(r) for r in run("MATCH (v:Vulnerability)<-[:ofVulnerability]-(f:Finding)-[:onAsset]->(a:Asset)" + FACTS)]


def case(cve, asset):
    """Any CVE on any asset, whether or not a finding is recorded."""
    rows = run("MATCH (v:Vulnerability {id:$cve}), (a:Asset {id:$asset}) "
               "OPTIONAL MATCH (f:Finding)-[:ofVulnerability]->(v) WHERE (f)-[:onAsset]->(a) WITH f, v, a"
               + FACTS, cve=cve, asset=asset)
    return _case(rows[0]) if rows else None


def decide_all():
    """Run inference for every finding and write the decisions back to the graph."""
    rb = rules()
    rows = []
    for c in cases():
        res = infer(c["facts"], rb)
        wm = res["facts"]
        rows.append({"finding": c["id"], "props": {k: wm.get(k) for k in
                     ("rating", "exposure", "automatable", "impact", "priority", "deadline")},
                     "fired": [{"rule": f["rule"], "order": f["order"]} for f in res["fired"]],
                     "actions": wm.get("action", []),
                     "methods": [m["id"] for m in c["methods"]
                                 if {"patch": "apply-patch", "workaround": "apply-workaround"}[m["kind"]] in wm.get("action", [])]})
    before = {r["id"]: r["p"] for r in run("MATCH (f:Finding)-[:hasDecision]->(d) RETURN f.id AS id, d.priority AS p")}
    run("MATCH (d:Decision) DETACH DELETE d")
    run("""
        UNWIND $rows AS row
        MATCH (f:Finding {id: row.finding})
        CREATE (f)-[:hasDecision]->(d:Decision {id: 'D-' + row.finding})
        SET d += row.props
        WITH d, row
        CALL (d, row) { UNWIND row.fired AS x MATCH (r:Rule {id: x.rule}) CREATE (d)-[:firedRule {order: x.order}]->(r) }
        CALL (d, row) { UNWIND row.actions AS x MATCH (c:Control {id: x}) CREATE (d)-[:recommends]->(c) }
        CALL (d, row) { UNWIND row.methods AS x MATCH (m:RemediationMethod {id: x}) CREATE (d)-[:usesMethod]->(m) }
        """, rows=rows)
    changed = sum(before.get(r["finding"]) != r["props"]["priority"] for r in rows) if before else 0
    return {"decided": len(rows), "changed": changed}


def consistency():
    """Check the stored facts against the ontology (loaded by n10s)."""
    problems = []
    for r in run("""
        MATCH (d:Class)<-[:DOMAIN]-(p:Relationship)-[:RANGE]->(r:Class)
        OPTIONAL MATCH (ds:Class)-[:SCO*0..]->(d)
        OPTIONAL MATCH (rs:Class)-[:SCO*0..]->(r)
        RETURN p.name AS rel, collect(DISTINCT ds.name) AS dom, collect(DISTINCT rs.name) AS ran"""):
        bad = run(f"MATCH (a)-[x:`{r['rel']}`]->(b) WHERE none(l IN labels(a) WHERE l IN $dom) "
                  "OR none(l IN labels(b) WHERE l IN $ran) RETURN count(x) AS n", dom=r["dom"], ran=r["ran"])[0]["n"]
        if bad:
            problems.append(f"{r['rel']}: {bad} links break its domain or range")
    used = {r["t"] for r in run("MATCH (f)-[x]->() WHERE NOT f:Resource RETURN DISTINCT type(x) AS t")}
    known = {r["n"] for r in run("MATCH (p:Relationship) RETURN p.name AS n")}
    problems += [f"relationship '{t}' is not in the ontology" for t in used - known]
    for label, rel in (("Finding", "ofVulnerability"), ("Finding", "onAsset"), ("Finding", "hasDecision")):
        n = run(f"MATCH (f:{label}) WHERE COUNT {{ (f)-[:{rel}]->() }} <> 1 RETURN count(f) AS n")[0]["n"]
        if n:
            problems.append(f"{n} {label} nodes do not have exactly one {rel}")
    return problems
