"""Build the knowledge base in Neo4j from the ontology, data files and rule base.

Everything in the VulnKB database is replaced. It must be the dedicated container
from docker-compose.yml, never a shared database.
"""
import json, sys, time
from . import engine, kb, network, rulebase
from .fetch import DATA

ONTOLOGY = DATA.parent / "ontology" / "vulnkb.ttl"


def library(v):
    """Remediation library entries for one CVE, taken from its NVD record."""
    out = []
    if v["fixedVersion"] or v["patchUrl"]:
        text = (f"Upgrade {v['product']} to a supported release at or above {v['fixedVersion']}" if v["fixedVersion"]
                else f"Install the vendor patch for {v['product']}")
        out.append({"id": "RM-" + v["id"][4:], "kind": "patch", "cve": v["id"], "summary": text,
                    "fixedVersion": v["fixedVersion"], "url": v["patchUrl"] or v["advisoryUrl"] or
                    "https://nvd.nist.gov/vuln/detail/" + v["id"]})
    if v["mitigationUrl"]:
        out.append({"id": "RW-" + v["id"][4:], "kind": "workaround", "cve": v["id"], "fixedVersion": None,
                    "summary": f"Follow the vendor mitigation for {v['product']}", "url": v["mitigationUrl"]})
    return out


def main():
    rb = rulebase.parse()
    problems = engine.verify(rb["rules"], rulebase.GIVEN)
    if problems:
        sys.exit("Rule base rejected:\n  " + "\n  ".join(problems))
    vulns = json.loads((DATA / "vulnerabilities.json").read_text(encoding="utf-8"))["cves"]
    assets = json.loads((DATA / "assets.json").read_text(encoding="utf-8"))

    for _ in range(40):                       # the container may still be starting
        try:
            kb.run("RETURN 1"); break
        except Exception:
            time.sleep(1.5)
    found = {r["l"] for r in kb.run("CALL db.labels() YIELD label RETURN label AS l")}
    if found & {"Student", "Lecturer", "Stream", "User"}:
        sys.exit("This database holds other data. Point VULNKB_URI at the VulnKB container.")
    kb.run("MATCH (n) DETACH DELETE n")

    # 1. Ontology
    kb.run("CREATE CONSTRAINT n10s_unique_uri IF NOT EXISTS FOR (r:Resource) REQUIRE r.uri IS UNIQUE")
    kb.run("CALL n10s.graphconfig.init({handleVocabUris: 'IGNORE'}) YIELD param RETURN count(*)")
    r = kb.run("CALL n10s.onto.import.inline($ttl, 'Turtle')", ttl=ONTOLOGY.read_text(encoding="utf-8"))[0]
    print("ontology:", r["terminationStatus"], r["triplesLoaded"], "triples")
    for label in ("Vulnerability", "Weakness", "Asset", "Finding", "RemediationMethod", "Control", "Rule", "Source", "Decision", "EntryPoint"):
        kb.run(f"CREATE CONSTRAINT {label.lower()}_id IF NOT EXISTS FOR (n:{label}) REQUIRE n.id IS UNIQUE")

    # 2. Facts
    keep = ("id", "published", "description", "cvss", "vector", "AV", "AC", "PR", "UI", "C", "I", "A", "inKEV", "kevAdded", "split")
    kb.run("""UNWIND $rows AS r CREATE (v:Vulnerability) SET v = r.props
              FOREACH (_ IN CASE WHEN r.props.inKEV THEN [1] ELSE [] END | SET v:ExploitedVulnerability)
              MERGE (p:Product {name: r.product}) CREATE (v)-[:affects]->(p)
              FOREACH (w IN r.cwe | MERGE (x:Weakness {id: w}) CREATE (v)-[:hasWeakness]->(x))""",
           rows=[{"props": {k: v[k] for k in keep}, "product": v["product"], "cwe": v["cwe"]} for v in vulns])
    kb.run("""UNWIND $rows AS r CREATE (a:Asset) SET a = r.props
              WITH a, r UNWIND r.runs AS p MERGE (x:Product {name: p}) CREATE (a)-[:runs]->(x)""",
           rows=[{"props": {k: a[k] for k in ("id", "name", "networkFacing", "ipType", "hosting", "publishedBy", "accessLimit", "criticality", "note")},
                  "runs": a["runs"]} for a in assets])
    kb.run("""MATCH (v:Vulnerability)-[:affects]->(:Product)<-[:runs]-(a:Asset)
              CREATE (f:Finding {id: v.id + '@' + a.id})
              CREATE (f)-[:ofVulnerability]->(v) CREATE (f)-[:onAsset]->(a)""")
    kb.run("""UNWIND $rows AS r MATCH (v:Vulnerability {id: r.cve})
              CREATE (m:RemediationMethod {id: r.id, summary: r.summary, url: r.url, fixedVersion: r.fixedVersion})
              FOREACH (_ IN CASE WHEN r.kind = 'patch' THEN [1] ELSE [] END | SET m:Patch)
              FOREACH (_ IN CASE WHEN r.kind = 'workaround' THEN [1] ELSE [] END | SET m:Workaround)
              CREATE (m)-[:addresses]->(v)""", rows=[m for v in vulns for m in library(v)])

    # 3. Rules and controls
    kb.run("UNWIND $rows AS r CREATE (c:Control) SET c = r", rows=[{"id": k, **v} for k, v in rb["controls"].items()])
    kb.run("UNWIND $rows AS r CREATE (c:Source) SET c = r", rows=[{"id": k, **v} for k, v in rb["sources"].items()])
    kb.run("""UNWIND $rows AS r MATCH (s:Source {id: r.source}) CREATE (n:Rule)-[:cites]->(s) SET n = r.props
              FOREACH (c IN r.conditions | CREATE (n)-[:hasCondition {order: c.order}]->
                (:Condition {attribute: c.attribute, operator: c.operator, value: c.value}))""",
           rows=[{"source": r["source"], "props": {"position": i, **{k: r[k] for k in
                  ("id", "stage", "salience", "enabled", "attribute", "value", "because")}},
                  "conditions": [{**c, "order": j} for j, c in enumerate(r["conditions"])]}
                 for i, r in enumerate(rb["rules"])])

    # 4. Inference
    print("inference:", kb.decide_all())

    # 5. Network analysis (GDS). It reads the decisions and does not change them.
    network.load_links()
    top = network.analyse()[0]
    print("network analysis: top stepping stone is", top["id"])
    bad = kb.consistency()
    print("ontology check:", bad or "consistent")
    for r in kb.run("MATCH (n) WHERE NOT n:Resource RETURN labels(n)[0] AS l, count(*) AS n ORDER BY l"):
        print(f"  {r['l']:20}{r['n']:5}")
    if bad:
        sys.exit(1)


if __name__ == "__main__":
    main()
