"""VulnKB web interface. Start with: python -m vulnkb.app  ->  http://127.0.0.1:5070"""
import json
from flask import Flask, abort, redirect, render_template, request, url_for
from neo4j.exceptions import DriverError, Neo4jError
from . import kb, network
from .engine import infer, support, why_not
from .evaluate import OUT, P
from .rulebase import STAGES

app = Flask(__name__)
NAMES = {"P1": "Urgent", "P2": "High", "P3": "Medium", "P4": "Low"}
CONTEXT = {"networkFacing": ["yes", "no"], "ipType": ["public", "private"], "hosting": ["cloud", "on-prem"],
           "publishedBy": ["none", "load-balancer", "reverse-proxy"], "accessLimit": ["none", "vpn", "allow-list"],
           "criticality": ["low", "medium", "high"]}
LABEL = {"networkFacing": "Network-facing", "ipType": "IP address", "hosting": "Hosting", "publishedBy": "Published by",
         "accessLimit": "Access limit", "criticality": "Criticality", "inKEV": "In CISA KEV", "cvss": "CVSS score",
         "rating": "Rating", "exposure": "Exposure", "automatable": "Automatable", "impact": "Technical impact",
         "priority": "Priority", "deadline": "Deadline", "action": "Action", "cwe": "Weakness", "AV": "Attack vector",
         "AC": "Attack complexity", "PR": "Privileges required", "UI": "User interaction", "C": "Confidentiality impact",
         "I": "Integrity impact", "A": "Availability impact", "patchAvailable": "Patch in library",
         "workaroundAvailable": "Workaround in library"}
CODES = {"AV": {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}, "AC": {"L": "low", "H": "high"},
         "PR": {"N": "none", "L": "low", "H": "high"}, "UI": {"N": "none", "R": "required"},
         **{k: {"H": "high", "L": "low", "N": "none"} for k in "CIA"}}


@app.template_filter("label")
def label(k):
    return LABEL.get(k, k)


def show(attr, v):
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, list):
        return ", ".join(str(show(attr, x)) for x in v) or "none listed"
    if v is None:
        return "unknown"
    return CODES.get(attr, {}).get(v, v)


app.jinja_env.globals.update(show=show, NAMES=NAMES, P=P)


@app.template_filter("condition")
def condition(c):
    op = {"=": "is", "!=": "is not", "in": "is one of", ">=": "≥", "<=": "≤"}.get(c["operator"], c["operator"])
    v = " or ".join(c["value"]) if c["operator"] == "in" else show(c["attribute"], c["value"])
    return f"{label(c['attribute'])} {op if op != 'is one of' else 'is'} {v}"


def proof_graph(chain):
    """Lay out the supporting rules as fact -> conclusion columns for the SVG."""
    made = {f["rule"]: f for f in chain}
    nodes, depth = {}, {}

    def visit(rule):
        f, key = made[rule], made[rule]["attribute"]
        if key not in nodes:
            d = 0
            for p in f["premises"]:
                if p["from"]:
                    d = max(d, visit(p["from"]))
                else:
                    nodes.setdefault(p["attribute"], {"key": p["attribute"], "value": show(p["attribute"], p["actual"]), "rule": None})
                    depth[p["attribute"]] = 0
            depth[key] = d + 1
            nodes[key] = {"key": key, "value": show(key, f["value"]), "rule": rule}
        return depth[key]

    visit(chain[-1]["rule"])
    columns = {}
    for k, n in nodes.items():
        columns.setdefault(depth[k], []).append(n)
    rows, w, h, dx, dy = max(map(len, columns.values())), 168, 44, 222, 58
    for d, col in columns.items():
        for i, n in enumerate(col):
            n["x"], n["y"] = (d - min(columns)) * dx, (i + (rows - len(col)) / 2) * dy
    edges = [{"a": nodes[p["attribute"]], "b": nodes[f["attribute"]]} for f in chain for p in f["premises"]]
    return {"nodes": list(nodes.values()), "edges": edges, "w": w, "h": h,
            "width": (max(columns) - min(columns)) * dx + w, "height": rows * dy - (dy - h)}


@app.route("/")
def queue():
    rows = [dict(r) for r in kb.run("""
        MATCH (v:Vulnerability)<-[:ofVulnerability]-(f:Finding)-[:onAsset]->(a:Asset), (f)-[:hasDecision]->(d:Decision)
        RETURN v.id AS cve, v.cvss AS cvss, v.inKEV AS kev, a.id AS asset, a.name AS asset_name,
               d.priority AS priority, d.deadline AS deadline, d.rating AS rating, d.exposure AS exposure,
               [(v)-[:affects]->(p) | p.name][0] AS product
        ORDER BY priority, kev DESC, cvss DESC, cve, asset""")]
    counts = {p: sum(r["priority"] == p for r in rows) for p in P}
    assets = sorted({(r["asset"], r["asset_name"]) for r in rows})
    total = len(rows)
    p, a = request.args.get("priority"), request.args.get("asset")
    rows = [r for r in rows if (not p or r["priority"] == p) and (not a or r["asset"] == a)]
    return render_template("queue.html", rows=rows, counts=counts, assets=assets, total=total, p=p, a=a)


@app.route("/servers")
def servers():
    rows = [dict(r) for r in kb.run("""
        MATCH (a:Asset)
        CALL (a) { MATCH (a)<-[:onAsset]-()-[:hasDecision]->(d) RETURN count(d) AS n, sum(CASE d.priority WHEN 'P1' THEN 1 ELSE 0 END) AS p1,
                          min(d.exposure) AS exposure }
        RETURN a{.*} AS a, [(a)-[:runs]->(p) | {name: p.name, n: COUNT { (p)<-[:affects]-(:Vulnerability) }}] AS software,
               n, p1, exposure ORDER BY a.id""")]
    for r in rows:
        r["software"].sort(key=lambda s: s["name"])
    return render_template("servers.html", rows=rows, total=sum(r["n"] for r in rows))


@app.route("/case")
def case():
    vulns = [dict(r) for r in kb.run("MATCH (v:Vulnerability)-[:affects]->(p:Product) "
                                     "RETURN p.name AS product, v.id AS id, v.cvss AS cvss ORDER BY product, id DESC")]
    assets = [dict(r) for r in kb.run("MATCH (a:Asset) RETURN a.id AS id, a.name AS name ORDER BY id")]
    cve, asset = request.args.get("cve", ""), request.args.get("asset", "")
    ctx = dict(vulns=vulns, assets=assets, cve=cve, asset=asset, case=None)
    if not (cve and asset):
        return render_template("case.html", **ctx)
    c = kb.case(cve, asset)
    if not c:
        abort(404, "That CVE or asset is not in the knowledge base.")
    stored = {k: show(k, c["asset"][k]) for k in CONTEXT}
    chosen = {k: request.args[k] if request.args.get(k) in opts else stored[k] for k, opts in CONTEXT.items()}
    changed = [k for k in CONTEXT if chosen[k] != stored[k]]
    for k in changed:
        c["facts"][k] = chosen[k] == "yes" if k == "networkFacing" else chosen[k]
    rules = kb.rules()
    res = infer(c["facts"], rules)
    wm, chain = res["facts"], support(res, "deadline")
    reasons = [f for f in support(res, "priority")]
    prio = wm.get("priority")
    higher = P[P.index(prio) - 1] if prio and prio != "P1" else None
    misses = sorted(why_not(res, rules, "priority", higher), key=lambda m: len(m["missing"])) if higher else []
    original = infer(kb.case(cve, asset)["facts"], rules)["facts"].get("priority") if changed else None
    installed = c["id"] is not None
    library = {"apply-patch": "patch", "apply-workaround": "workaround"}
    ctl = kb.controls()
    actions = [{**ctl[a], "rule": next(f for f in res["fired"] if f["value"] == a),
                "method": next((m for m in c["methods"] if m["kind"] == library.get(a)), None)} for a in wm.get("action", [])]
    return render_template("case.html", **ctx | dict(case=c, wm=wm, res=res, reasons=reasons, higher=higher, misses=misses,
                           actions=actions, chosen=chosen, stored=stored, changed=changed, original=original,
                           options=CONTEXT, graph=proof_graph(chain) if chain else None, sources=kb.sources(), installed=installed))


@app.post("/methods")
def add_method():
    """Knowledge maintenance: add a patch to the remediation library."""
    cve, asset = request.form["cve"], request.form.get("asset", "")
    summary, link = request.form["summary"].strip()[:300], request.form["url"].strip()
    if not summary or not link.startswith(("https://", "http://")):
        abort(400, "A description and a web link are both needed.")
    kb.run("""MATCH (v:Vulnerability {id: $cve})
              MERGE (m:RemediationMethod {id: 'RM-' + substring($cve, 4)}) SET m:Patch, m.summary = $s, m.url = $u
              MERGE (m)-[:addresses]->(v)""", cve=cve, s=summary, u=link)
    kb.decide_all()
    network.analyse()
    return redirect(url_for("case", cve=cve, asset=asset))


@app.route("/rules")
def rules():
    rb = kb.rules()
    used = {r["id"]: r["n"] for r in kb.run("MATCH (r:Rule) RETURN r.id AS id, COUNT { (:Decision)-[:firedRule]->(r) } AS n")}
    return render_template("rules.html", stages=[(s, [r for r in rb if r["stage"] == s]) for s in STAGES],
                           used=used, sources=kb.sources(), total=len(rb), off=sum(not r["enabled"] for r in rb),
                           changed=request.args.get("changed", type=int), rule=request.args.get("rule"))


@app.post("/rules/<rid>/toggle")
def toggle(rid):
    if not kb.run("MATCH (r:Rule {id: $id}) SET r.enabled = NOT r.enabled RETURN r.id", id=rid):
        abort(404)
    changed = kb.decide_all()["changed"]
    network.analyse()
    return redirect(url_for("rules", changed=changed, rule=rid))


# Fixed places on the network map: column, row. Unknown servers go to the last column.
MAP = {"internet": (0, 2.5), "blog-01": (1, 0), "vpn-01": (1, 1), "forms-01": (1, 2), "lms-01": (1, 3), "web-01": (1, 4), "api-01": (1, 5),
       "vc-01": (2, .5), "wiki-01": (2, 1.5), "mail-01": (3, 1.5), "db-01": (3, 2.5), "ci-01": (2, 3.5), "mon-01": (2, 4.5),
       "cache-01": (3, 5), "lab-01": (3, 0)}


def network_map(servers, links, path):
    """Place servers and links for the SVG."""
    w, h, dx, dy = 150, 46, 262, 78
    info = {s["id"]: s for s in servers} | {"internet": None}
    at = {n: MAP.get(n, (3, i)) for i, n in enumerate(info)}
    nodes = [{"id": n, "x": at[n][0] * dx + 4, "y": at[n][1] * dy + 4, "s": s, "on": n in path} for n, s in info.items()]
    steps, edges = set(zip(path, path[1:])), []
    for l in links:
        (ax, ay), (bx, by) = at[l["a"]], at[l["b"]]
        x1, y1, x2, y2 = ax * dx + 4, ay * dy + 4 + h / 2, bx * dx + 4, by * dy + 4 + h / 2
        if ax == bx:                                      # same column: a short curve on the right
            x1, x2 = x1 + w, x2 + w
            d = f"M{x1},{y1} C{x1+44},{y1} {x2+44},{y2} {x2+3},{y2}"
        elif bx > ax:
            x1 += w
            d = f"M{x1},{y1} C{x1+56},{y1} {x2-56},{y2} {x2-3},{y2}"
        else:                                             # back towards the internet side
            x2 += w
            d = f"M{x1},{y1+9} C{x1-56},{y1+9} {x2+56},{y2+9} {x2+3},{y2+9}"
        edges.append({"d": d, "on": (l["a"], l["b"]) in steps})
    edges.sort(key=lambda e: e["on"])
    return {"nodes": nodes, "edges": edges, "w": w, "h": h, "width": 3 * dx + w + 8, "height": 5 * dy + h + 8}


@app.route("/network")
def network_page():
    servers = network.servers()
    by_id = {s["id"]: s for s in servers}
    target = request.args.get("target") if request.args.get("target") in by_id else "db-01" if "db-01" in by_id else servers[0]["id"]
    path = by_id[target]["attackPath"] or []
    return render_template("network.html", servers=servers, by_id=by_id, target=target, path=path,
                           map=network_map(servers, network.links(), path))


@app.route("/evaluation")
def evaluation():
    f = OUT / "results.json"
    return render_template("evaluation.html", r=json.loads(f.read_text(encoding="utf-8")) if f.exists() else None)


@app.errorhandler(DriverError)
@app.errorhandler(Neo4jError)
def no_database(e):
    app.logger.error("%s", e)
    return render_template("error.html", title="The knowledge base is not reachable",
                           text="Start it with “docker compose up -d”, wait a few seconds, then reload this page."), 503


@app.errorhandler(400)
@app.errorhandler(404)
def bad(e):
    return render_template("error.html", title="That did not work", text=e.description), e.code


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5070)
