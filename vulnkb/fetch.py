"""Knowledge acquisition: download CVE facts from NVD and the CISA KEV catalogue.

NVD is asked once per product (by CPE), so no CVE is hand-picked. The anonymous
NVD limit is 5 requests per 30 s, hence the pause. Output: data/pool.json
"""
import json, time, urllib.parse, urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PRODUCTS = {
    "OpenSSH": "a:openbsd:openssh", "Apache HTTP Server": "a:apache:http_server",
    "Apache Tomcat": "a:apache:tomcat", "nginx": "a:f5:nginx", "PHP": "a:php:php",
    "Moodle": "a:moodle:moodle", "WordPress": "a:wordpress:wordpress",
    "Confluence Data Center": "a:atlassian:confluence_data_center",
    "Jenkins": "a:jenkins:jenkins", "PostgreSQL": "a:postgresql:postgresql",
    "Redis": "a:redis:redis", "Grafana": "a:grafana:grafana",
    "FortiOS": "o:fortinet:fortios", "Exchange Server": "a:microsoft:exchange_server",
    "vCenter Server": "a:vmware:vcenter_server", "Apache Log4j": "a:apache:log4j",
}


def get(url):
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "vulnkb-course-project"})
            with urllib.request.urlopen(req, timeout=90) as r:
                return json.load(r)
        except Exception as e:
            print("  retry:", e, flush=True)
            time.sleep(8 * (attempt + 1))
    raise RuntimeError("could not download " + url)


def fixed_version(cve, cpe):
    """Highest first-fixed version NVD lists for this product, if any."""
    found = [m["versionEndExcluding"] for c in cve.get("configurations", [])
             for n in c["nodes"] for m in n["cpeMatch"]
             if m["criteria"].startswith("cpe:2.3:" + cpe + ":") and "versionEndExcluding" in m]
    key = lambda v: [int(p) if p.isdigit() else 0 for p in v.replace("-", ".").split(".")]
    return max(found, key=key) if found else None


def parse(cve, product, cpe, kev):
    """Reduce one NVD record to the facts we use; None if CVSS or SSVC is missing."""
    m = cve.get("metrics", {})
    scores = m.get("cvssMetricV31") or m.get("cvssMetricV30") or []
    ssvc = m.get("ssvcV203") or []
    if not scores or not ssvc:
        return None
    s = next((x for x in scores if x["type"] == "Primary"), scores[0])["cvssData"]
    opts = {k: v for o in ssvc[0]["ssvcData"]["options"] for k, v in o.items()}
    if not {"exploitation", "automatable", "technicalImpact"} <= set(opts):
        return None
    tags = {}
    for r in cve.get("references", []):
        for t in r.get("tags", []):
            tags.setdefault(t, r["url"])
    vec = dict(p.split(":") for p in s["vectorString"].split("/")[1:])
    k = kev.get(cve["id"])
    return {
        "id": cve["id"], "product": product, "published": cve["published"][:10],
        "description": next(d["value"] for d in cve["descriptions"] if d["lang"] == "en"),
        "cvss": s["baseScore"], "vector": s["vectorString"],
        "AV": vec["AV"], "AC": vec["AC"], "PR": vec["PR"], "UI": vec["UI"],
        "C": vec["C"], "I": vec["I"], "A": vec["A"],
        "cwe": sorted({d["value"] for w in cve.get("weaknesses", []) for d in w["description"]
                       if d["value"].startswith("CWE-")}),
        "inKEV": k is not None, "kevAdded": k and k["dateAdded"],
        "fixedVersion": fixed_version(cve, cpe),
        "patchUrl": tags.get("Patch"), "advisoryUrl": tags.get("Vendor Advisory"),
        "mitigationUrl": tags.get("Mitigation"),
        # CISA analyst labels: used ONLY by the evaluation, never loaded as facts
        "ssvc": {a: opts[a] for a in ("exploitation", "automatable", "technicalImpact")},
    }


def main():
    kev_doc = get(KEV)
    kev = {v["cveID"]: v for v in kev_doc["vulnerabilities"]}
    pool, seen = [], set()
    for product, cpe in PRODUCTS.items():
        q = urllib.parse.urlencode({"virtualMatchString": "cpe:2.3:" + cpe, "resultsPerPage": 2000})
        doc = get(NVD + q)
        rows = [parse(v["cve"], product, cpe, kev) for v in doc["vulnerabilities"]]
        rows = [r for r in rows if r and r["id"] not in seen]
        seen |= {r["id"] for r in rows}
        pool += rows
        print(f"{product:24} nvd={doc['totalResults']:5} usable={len(rows):4} "
              f"kev={sum(r['inKEV'] for r in rows)}", flush=True)
        time.sleep(6)
    out = {"retrieved": time.strftime("%Y-%m-%d"), "kevVersion": kev_doc["catalogVersion"], "cves": pool}
    (DATA / "pool.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print("total", len(pool))


if __name__ == "__main__":
    main()
