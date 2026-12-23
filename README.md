# VulnKB

A knowledge-based system that decides which vulnerability to fix first, by when and how, and explains why.
OWL ontology + 35 IF–THEN rules in Neo4j, a forward-chaining engine in Python, and a web interface.
Neo4j Graph Data Science (GDS) analyses the network between the servers: attack paths, stepping stones and segments.

## Run it (PowerShell)

Needs Docker Desktop and Python 3.10 or later.

```powershell
docker compose up -d
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m vulnkb.load
.venv\Scripts\python -m vulnkb.app
```

The first start takes a minute or two while Neo4j copies the GDS plugin from its image.

- Web app: http://127.0.0.1:5070
- Neo4j Browser: http://localhost:7476, connect to `localhost:7689`, user `neo4j`, password `vulnkb-local` (local demo only)

`vulnkb.load` rebuilds the database from the files, so it also resets switched-off rules and patches added in the app.

## Demo script (about 5 minutes)

1. **Queue**: 201 findings ordered by priority. Filter by server. **Servers** lists the 14 simulated servers, their software and how a CVE is matched to them.
2. **Check a case**: CVE-2023-0568 on `web-01` gives P2, 14 days. Show the graph and the rules.
3. Same CVE on `lab-01` gives P4. Same score, different answer. Open "Why not P3 Medium?".
4. On `web-01`, set *Access limit* to `vpn` and press **Try this context**.
5. **Rules**: turn off E2. 33 findings change priority, with no code changed. Turn it back on.
6. **Neo4j Browser**: show the same decision as a graph:
   ```cypher
   MATCH p=()<-[:ofVulnerability]-(f:Finding {id:'CVE-2023-0568@web-01'})-[:onAsset]->(),
         q=(f)-[:hasDecision]->()-[:firedRule|recommends|usesMethod]->()
   RETURN p, q
   ```
7. **Network**: easiest attack path to `db-01`. `vpn-01` has few P1 findings but the highest betweenness; fixing it cuts off four servers.
8. **Evaluation**: 83.3% agreement against 46.7% for CVSS alone.

## Files

| Path | Content |
|---|---|
| `report/VulnKB_Final_Report.pdf` | Project report (source: `report.typ`, build: `report/build.py`) |
| `VulnKB_Presentation_with_scope.pptx` | Final presentation (`VulnKB_Presentation.pptx` is the version without the objectives and scope slides) |
| `ontology/vulnkb.ttl` | Ontology, opens in Protégé |
| `rules/rules.yaml` | Rule base; edit here, then reload |
| `data/` | Vulnerabilities, simulated servers and network links (`network.json`), reference tables and labels |
| `vulnkb/` | Downloader, loader, engine, network analysis (`network.py`), comparison of fixing orders (`compare.py`), web app, evaluation |
| `tests/` | `.venv\Scripts\python -m unittest` |
| `evaluation/` | Results, all test cases, hash of the frozen rules, blank labelling sheet |

## Team labelling (still to do)

Each member fills one column of `evaluation/label_sheet.csv` with P1–P4, alone and without opening VulnKB. Then:

```powershell
.venv\Scripts\python -m vulnkb.labelling score
```
