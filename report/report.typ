// VulnKB final report (team version, December 2026).
// Typography: Times New Roman everywhere; terms and file names in italic;
// one monospace font (Consolas) used only inside boxed code listings.
// Numbers and the rule table are read from the project files.
// Build from the project folder:  .venv/Scripts/python report/build.py
#let res = json("/evaluation/results.json")
#let rb = yaml("/rules/rules.yaml")
#let assets = json("/data/assets.json")
#let vulns = json("/data/vulnerabilities.json").cves
#let cves(p) = vulns.filter(v => v.product == p).len()
#let net = json("/evaluation/network.json")
#let raw-links = json("/data/network.json").links
#let fo = json("/evaluation/fix_order.json")
#let d1(x) = { let s = str(calc.round(x, digits: 1)); if s.contains(".") { s } else { s + ".0" } }
#let cases = csv("/evaluation/cases.csv", row-type: dictionary)
#let vk = res.against_bod.vulnkb
#let base = res.against_bod.cvss_only
#let pct(x) = str(calc.round(x * 100, digits: 1)) + "%"
#let pct0(x) = str(calc.round(x * 100)) + "%"
#let n2(x) = { let s = str(calc.round(x, digits: 2)); if s.len() == 3 { s + "0" } else { s } }

// ---------- Type system ----------
#let serif = "Times New Roman"
#let mono = "Consolas"
#set document(title: "VulnKB: Final Project Report", author: "VulnKB team")
#set page(paper: "a4", margin: (x: 22mm, y: 22mm), footer: context align(center, text(10pt, counter(page).display("1"))))
#set text(font: serif, size: 11pt, lang: "en")
#set par(justify: true, leading: 0.6em, spacing: 1.1em)
#set heading(numbering: "1.1")
#show heading: set text(font: serif)
#show heading.where(level: 1): it => { if it.body != [Conclusion] { pagebreak(weak: true) }; block(above: 18pt, below: 12pt, text(16pt, it)) }
#show heading.where(level: 2): set text(12.5pt)
#show heading.where(level: 2): set block(above: 1.4em, below: 0.8em)
// inline terms, identifiers and file names: italic Times, same size as the text around them
#show raw: set text(size: 1.25em)   // undo Typst's default 0.8em shrink of code text
#show raw.where(block: false): it => text(font: serif, style: "italic", it.text)
// code listings: one monospace font, one size, in a light box
#show raw.where(block: true): it => block(width: 100%, fill: luma(247), stroke: 0.5pt + luma(190), inset: 8pt, radius: 2pt, breakable: false, text(font: mono, size: 9pt, it))
#set list(indent: 0.6em, spacing: 0.7em)
#set enum(indent: 0.6em, spacing: 0.7em)
// tables: Times 10pt everywhere, bold header row, light rules
#set table(stroke: (x, y) => (bottom: if y == 0 { 0.8pt } else { 0.3pt + luma(170) }), inset: (x: 5pt, y: 4pt), align: left)
#show table: set text(size: 10pt)
#show table: set par(justify: false, leading: 0.5em)
#show table.cell.where(y: 0): strong
#show figure.caption: set text(size: 10pt)
#show figure.where(kind: table): set figure.caption(position: top)
#show figure.where(kind: table): set block(breakable: false)
#show figure: set block(above: 1.2em, below: 1.2em)
#let shot(f, w: 100%) = block(stroke: 0.5pt + luma(170), image("img/" + f, width: w))

// ---------- Cover ----------
#page(footer: none, align(center + horizon)[
  #image("img/Lambang-ITS.png", width: 4cm)
  #v(24pt)
  #text(28pt, weight: "bold")[VulnKB]
  #v(10pt)
  #text(14pt)[A knowledge-based decision support system for \ context-aware vulnerability remediation]
  #v(24pt)
  Knowledge-Based Systems \ Final Project Report
  #v(24pt)
  #grid(columns: 2, column-gutter: 16pt, row-gutter: 5pt, align: left,
    [Fadhil Revinno Hairiman], [5025231002],
    [Isabel Hayaaulia Ismail], [5025241082],
    [Ardian Saptaguna Yudistira], [5025241079],
    [Muhammad Umar Rusjanto], [5025231176])
  #v(24pt)
  Institut Teknologi Sepuluh Nopember \ December 2026
  #v(12pt)
  Project files: #link("https://github.com/eggboixd/vuln-kb")[github.com/eggboixd/vuln-kb]
])

// ---------- Abstract ----------
#heading(numbering: none, outlined: false)[Abstract]
Security scanners report more vulnerabilities than a team can fix at once, and the usual way to sort them, the CVSS score, ignores the server a flaw sits on. VulnKB is a knowledge-based system that takes a vulnerability and a server and returns a priority (P1 to P4), a deadline, the actions to take and the reasons for them. It represents its knowledge in two forms: an OWL ontology that describes vulnerabilities, servers and fixes, and #rb.rules.len() production rules that each cite an official source. Both live in one Neo4j graph. A forward-chaining engine, written for the project, applies the rules and explains every decision, including why a higher priority was not given. A second layer uses Neo4j Graph Data Science (GDS) to analyse the network between the servers: it finds the easiest attack path to each server and the servers an attacker is most likely to pass through. On #res.n held-out vulnerabilities VulnKB agrees with CISA's current directive BOD 26-04 in #pct(vk.agreement) of cases, against #pct(base.agreement) for ranking by CVSS alone. Validation by human experts has not been done yet and is reported as open work.

#pagebreak()
#outline(depth: 2)

// ---------- Guideline coverage ----------
#heading(numbering: none, outlined: false)[Guideline coverage]
#figure(caption: [Where each required component and deliverable of the Final Project Guidelines is covered])[#table(columns: (auto, 1fr, auto),
  [Guideline item], [Content], [Section],
  [1. Case study / domain], [Problem, domain and background; why a knowledge-based approach; objectives and scope], [1],
  [2. Dataset / knowledge sources], [Sources, how knowledge was collected and selected, data samples], [2],
  [3. Method], [Knowledge representations and why; reasoning mechanism; processing to output; graph analysis with GDS], [3],
  [4. Implementation], [Working web system; integration of representation and reasoning; input, processing, output examples; network analysis], [4],
  [5. Evaluation], [Test cases and metrics; coverage; validation; results, limitations, improvements], [5],
  [Deliverable: report], [This document, covering all five components], [1–5],
  [Deliverable: system demo], [Flask web application and 5-minute demo script], [4.7, B],
  [Deliverable: KR model], [OWL ontology (`ontology/vulnkb.ttl`) and rule base (`rules/rules.yaml`)], [3, A],
  [Deliverable: evaluation evidence], [`evaluation/results.json`, `cases.csv`, frozen-rule hash, tests], [5])]

#heading(numbering: none, outlined: false)[Project files]
All files are in the GitHub repository #link("https://github.com/eggboixd/vuln-kb")[https://github.com/eggboixd/vuln-kb]. The `README.md` explains how to run the system.
#figure(caption: [Where each project file is in the repository])[#table(columns: (auto, 1fr),
  [File], [Path],
  [Final report], [`report/VulnKB_Final_Report.pdf`],
  [Presentation], [`VulnKB_Presentation_with_scope.pptx`],
  [Knowledge representation], [`ontology/vulnkb.ttl` (ontology), `rules/rules.yaml` (rules)],
  [Reasoning engine], [`vulnkb/engine.py`],
  [Web interface], [`vulnkb/app.py`, `vulnkb/templates/`, `vulnkb/static/`],
  [Network analysis], [`vulnkb/network.py`, `vulnkb/compare.py`],
  [Dataset], [`data/`],
  [Evaluation results and tests], [`evaluation/`, `tests/`])]

*Revisions after the presentation.* The project was presented on 23 December 2026 and no revisions were requested.

= Introduction to the Case Study

== Domain, problem and background
The domain is *vulnerability management*, the routine work of deciding which known software flaws to fix first. Each flaw is published with a CVE identifier and a CVSS score between 0 and 10 that rates its severity in general @cvss. A typical organisation runs many servers, and a scanner may list hundreds of findings across them. Staff can fix only a few each week.

Ranking by CVSS alone has a known weakness: the score describes the flaw, not the place where it is found. Consider CVE-2023-0568, a PHP flaw with a CVSS score of 8.1. On a public web server it deserves a fix within days. On an isolated teaching-lab server the same flaw can wait for the next upgrade. In practice this judgement sits in the heads of a few analysts, so answers differ from person to person and are hard to justify.

In June 2026 CISA replaced its earlier patching directives with BOD 26-04, which sets four deadlines according to public exposure, known exploitation, automatability and technical impact @bod. CERT/CC publishes a similar decision method, SSVC @ssvc. Expert knowledge for this task therefore exists, but it is written as tables and prose, not as something a program can apply to a given server.

== Why a knowledge-based approach is suitable
- *The knowledge already exists as rules.* Directive tables and decision trees translate directly into IF–THEN rules, and experts can read and check them.
- *Decisions must be explained.* An administrator told to take a server offline within three days will ask why. A trace of fired rules answers that question; a score does not.
- *Policy changes.* BOD 26-04 appeared during this course year. When knowledge is stored as data, a policy change means editing rules, not rewriting the program.
- *Labelled data is scarce.* We know of no public dataset that pairs vulnerabilities with server context and the correct deadline, so a learned model would have nothing to learn from.
- *Defaults and exceptions are natural.* "Unless a rule says otherwise, the finding can wait for the next upgrade" is easy to state with rule priorities and hard to state in a purely descriptive formalism.

== Objectives and scope
VulnKB takes a vulnerability and a server and returns a priority, a deadline, a list of actions and the reasons. The objectives are to:
+ model vulnerabilities, servers and fixes in one ontology;
+ keep a remediation library that maps each CVE to a patch or workaround;
+ encode the decision knowledge as rules that each cite a source;
+ explain every decision, including why a higher priority was not given;
+ analyse the network between the servers with graph algorithms, to show how an attack could spread;
+ agree with an expert framework on at least 80% of unseen cases.

*In scope:* ranking findings, setting deadlines, recommending actions, explaining, "what if" analysis, and attack-path analysis of the server network. *Out of scope:* scanning systems, installing patches, and comparing installed versions with affected ranges. The system assumes a scanner has already confirmed that a server is affected. The servers are simulated; the vulnerability data is real.

*Revision of the proposal.* The proposal decided each finding on its own. The network analysis with GDS was added as a revision, because servers are connected: a flaw on one server can open the way to another.

= Dataset and Knowledge Sources

== Sources of knowledge
#figure(caption: [Knowledge sources and how each is used])[#table(columns: (auto, 1fr, 1fr),
  [Source], [What it provides], [Used for],
  [NVD @nvd], [CVSS score and vector, CWE weakness, affected and fixed versions, advisory links], [Vulnerability facts; remediation library],
  [CISA KEV @kev], [Vulnerabilities known to be exploited in the wild], [The `inKEV` fact],
  [CISA BOD 26-04 @bod], [Decision table with four deadlines], [Priority and deadline rules; main test reference],
  [SSVC @ssvc], [Definitions of exposure, automatable and technical impact; Deployer tree], [Exposure and attack rules; second test reference],
  [NIST SP 800-40r4 @nist], [Patching, workarounds, isolation], [Action rules],
  [CISA Vulnrichment @vulnrichment], [CISA analysts' SSVC labels per CVE], [Testing only; never loaded by the system],
  [Project team], [14 simulated servers with network context, and #raw-links.len() links between them], [Asset facts; network analysis])] <tab-sources>

The first plan was to base the rules on BOD 22-01. CISA revoked that directive, with BOD 19-02, on 10 June 2026 and issued BOD 26-04. The rules and the test reference were moved to the new directive because it already decides on exposure, KEV status, automatability and impact, which makes server context part of official policy.

== How the knowledge was collected and selected
+ *Download.* `fetch.py` queried NVD for all CVEs of 16 server products (web servers, application servers, CI and wiki tools, databases, VPN and mail software, and others) and kept those with both a CVSS v3 score and a CISA label. This gave 1,275 CVEs, retrieved on 18 December 2026.
+ *Selection.* `select.py` drew up to 4 KEV and 6 non-KEV CVEs per product with a fixed random seed, giving 137 CVEs of which 43 are in KEV. KEV entries were over-sampled on purpose: they are rare but matter most.
+ *Split.* Each product group was halved by CVE: 67 CVEs for development and 70 held out. The split was made before any label was looked at.
+ *Rule acquisition.* Rules were written from the documents in @tab-sources and checked against the development half only.
+ *Remediation library.* 131 entries were generated from NVD advisory links and fixed-version ranges.
+ *Separation of labels.* CISA's analyst labels sit in `data/reference/` and are not loaded into the knowledge base. VulnKB must infer automatability and impact itself, as an analyst would for a new CVE.

== Data samples
#figure(caption: [Example vulnerability facts])[#table(columns: (auto, auto, auto, auto, auto, 1fr),
  [CVE], [Product], [CVSS], [KEV], [Weakness], [Vector],
  [CVE-2024-4577], [PHP], [9.8], [yes], [CWE-78], [AV:N/AC:L/PR:N/UI:N/S:U/ C:H/I:H/A:H],
  [CVE-2023-0568], [PHP], [8.1], [no], [CWE-131, CWE-770], [AV:N/AC:H/PR:N/UI:N/S:U/ C:H/I:H/A:H],
  [CVE-2023-43494], [Jenkins], [4.3], [no], [none listed], [AV:N/AC:L/PR:L/UI:N/S:U/ C:L/I:N/A:N])]

*Servers.* The 14 servers are simulated. The team wrote them to resemble a university's systems and to cover different situations: exposed and isolated, cloud and on-premises, important and unimportant. @tab-servers describes what each one is for and which software it runs, and @tab-context gives the context facts the rules use.

#figure(caption: [The 14 simulated servers and their software, with the number of CVEs per product])[#table(columns: (auto, auto, 1fr, 1.25fr, auto),
  [Server], [Purpose], [Software (CVEs)], [Description], [Findings],
  ..assets.map(a => (a.id, a.name, a.runs.map(p => p + " (" + str(cves(p)) + ")").join(", "), a.note, str(a.runs.map(cves).sum()))).flatten())] <tab-servers>

#figure(caption: [Context facts of the servers. `publishedBy` and `accessLimit` capture cases where the IP type alone misleads.])[#table(columns: (auto, auto, auto, auto, auto, auto, 1fr),
  [Server], [Network-facing], [IP], [Hosting], [Published by], [Access limit], [Criticality],
  ..assets.map(a => (a.id, if a.networkFacing { "yes" } else { "no" }, a.ipType, a.hosting, a.publishedBy, a.accessLimit, a.criticality)).flatten())] <tab-context>

== How a CVE is matched to a server
No real server was scanned. A CVE is linked to a server through the software that both refer to:
+ NVD lists the products that a CVE affects. This is stored as `affects`, from the vulnerability to the product.
+ @tab-servers lists the products that a server runs. This is stored as `runs`, from the asset to the product.
+ When both point to the same product, the system creates a _Finding_ for that CVE on that server.

For example, CVE-2023-0568 affects PHP. The servers web-01, lms-01 and lab-01 run PHP, so this one CVE gives three findings. Repeating this for all #vulns.len() CVEs gives #assets.map(a => a.runs.map(cves).sum()).sum() findings. The rules then decide how urgent each finding is, using the context in @tab-context.

```
MATCH (v:Vulnerability)-[:affects]->(:Product)<-[:runs]-(a:Asset)
CREATE (f:Finding {id: v.id + '@' + a.id}), ...
```

The match uses the product, not the installed version, so every server is assumed to run an affected version. In practice a vulnerability scanner would confirm this, and VulnKB would start from the scanner's findings.

== Links between servers

The network analysis needs to know which server can open a connection to which. These #raw-links.len() links are simulated, like the servers, and each has a service and a reason in `data/network.json`. They follow the server descriptions: for example, the build server accepts connections only through the VPN, and the teaching lab has no links because it is isolated.

#let sources = raw-links.map(l => l.from).dedup()
#figure(caption: [Simulated links between servers])[#table(columns: (auto, 1fr),
  [Server], [Can open a connection to (service)],
  ..sources.map(f => (f, raw-links.filter(l => l.from == f).map(l => l.to + " (" + l.service + ")").join(", "))).flatten())]

= Method

== Knowledge representations and why they were selected
VulnKB uses two representations that complement each other, as the guidelines require at least one.

*Ontology (what exists).* The ontology is written in OWL and opens in Protégé. It defines 16 classes and 13 object properties, together with data properties such as `cvss`, `inKEV`, `networkFacing`, `ipType`, `hosting`, `publishedBy`, `accessLimit` and `criticality`. Core classes are _Vulnerability_, _Weakness_, _Product_, _Asset_, _Finding_, _RemediationMethod_ (with subclasses _Patch_ and _Workaround_), _Control_, _Rule_, _Condition_, _Source_ and _Decision_. _Asset_ and _EntryPoint_ (the internet, where an attack starts) are both kinds of _NetworkNode_, and `canReach` links one network node to another. A _Finding_ links one vulnerability to one asset, and it is the unit the system decides on. The ontology was chosen because the domain is a web of typed things (products, flaws, servers, fixes) and a shared vocabulary lets the facts, the rules and the explanations refer to the same objects.

*Production rules (what to decide).* Decision knowledge is held as IF–THEN rules. They were chosen over OWL axioms for three reasons: domain experts and team members read them easily; they support defaults ("otherwise P4"), which the open-world logic of OWL does not; and each rule can carry a plain-language reason and a source.

Both are stored in a single Neo4j graph. The ontology is imported with the neosemantics (n10s) plugin @n10s. Rules, conditions, sources, findings and decisions are nodes in the same graph, so a decision links to the exact rules that produced it.

#figure(image("img/ontology.png", width: 100%), caption: [Main classes and relationships. Orange marks the case and its result; blue marks the rule base.])

The figure draws 12 of the 16 classes. It leaves out _NetworkNode_, the parent of _Asset_ and _EntryPoint_, and the subtypes _ExploitedVulnerability_, _Patch_ and _Workaround_. It has 14 arrows for 13 object properties because `canReach` is drawn twice: from the internet to a server, and from one server to another. Appendix D shows the full version with all 16 classes.

== Rule base
There are #rb.rules.len() rules in six stages, and each stage uses the conclusions of the stages before it. The full list, with sources, is in Appendix A.

#figure(caption: [Stages of reasoning])[#table(columns: (auto, auto, 1fr),
  [Stage], [Rules], [Question answered],
  [1. Rating], [S1–S4], [How severe is the flaw in general?],
  [2. Exposure], [E1–E4], [Who can reach this server?],
  [3. Attack], [X1–X3, T1–T2], [Can the attack be automated? Does it give total control?],
  [4. Priority], [R1–R11], [How urgent is it on this server?],
  [5. Deadline], [D1–D4], [By when must it be fixed?],
  [6. Action], [A1–A7], [What should be done, now and later?])]

#block(sticky: true)[Two examples, written as in the rule base:]
```
E1  IF networkFacing = true AND ipType = public AND accessLimit = none
    THEN exposure = High                              (source: BOD 26-04)

R7  IF exposure = High AND impact = total
    THEN priority = P2                                (source: BOD 26-04)
```

The deadlines are 3 days for P1, 14 days for P2, 60 days for P3 and "next system upgrade" for P4. Hosting does not change the priority; it selects the control (rule A4 for a cloud security group, A5 for an on-premises firewall). Rule R10, a team decision, lifts a severe flaw on a business-critical internal server from P4 to P3, because such a flaw should not wait for the next upgrade.

== Reasoning and inference mechanism
The engine is a forward-chaining production system. It knows nothing about security: rules are data, loaded from the graph.
+ *Match.* Find every rule whose conditions all hold in working memory. A condition on an unknown fact is false (closed-world assumption).
+ *Select.* Resolve conflicts by highest salience, then by the number of conditions, then by rule order.
+ *Act.* Assert the conclusion and repeat until no rule matches.

An attribute keeps the first value it receives, so the strongest rule wins and later rules for the same attribute are recorded as _overridden_. Defaults are rules with an empty condition list and the lowest salience in their stage. The attribute `action` is the one exception: it collects several values. Before loading, a checker rejects a rule base that has duplicate rules, unknown facts, missing sources or a rule that could fire before its inputs are ready.

Experta was the engine named in the proposal. It is no longer maintained and does not start on Python 3.10 or later, so a small engine of about 120 lines was written instead.

== How knowledge is processed into output
#figure(caption: [From facts to explained decision])[#table(columns: (auto, 1fr),
  [Step], [What happens],
  [1. Load facts], [Vulnerability (CVSS, vector, KEV, CWE), server context, and remediation methods are read from the graph for one finding.],
  [2. Infer], [Stages 1 to 6 run in order, each chaining on the previous result. Exposure, automatability and impact are inferred from server context and the CVSS vector.],
  [3. Decide], [The engine returns priority, deadline and a set of actions, plus the list of fired and overridden rules.],
  [4. Explain], [_Why_ walks back from the deadline and keeps only the rules it depends on. _Why not_ lists, for the next higher priority, the conditions that were not met.],
  [5. Store], [A `Decision` node is written to the graph, linked to each fired rule, the controls and the patch recommended.])]

_What if_ repeats the inference with a changed server context (for example, setting `accessLimit` to `vpn`) and shows the difference.

== Network analysis with Graph Data Science
The rules answer "how urgent is this flaw on this server?". They look at one finding at a time and cannot see that a server matters because of what lies behind it. The network analysis answers that second question with Neo4j Graph Data Science (GDS), a library of graph algorithms that runs inside the database @gds.

*Why GDS.* The servers, flaws and decisions are already a graph in Neo4j, so the algorithms run on the same data with no export. The algorithms are standard and tested, and their results are written back to the servers, where they can be queried with the rest of the knowledge.

*Step 1: build the network.* The nodes are the 14 servers and the internet. The links between servers come from the simulated network. The links from the internet are not typed in: they are created for every server whose exposure the rules inferred as High. If a rule changes, the network changes with it.

*Step 2: give each link a cost.* The cost says how hard it is to take over the server at the end of the link, judged by its easiest finding. The levels are a choice of the team, and they reuse facts and conclusions the knowledge base already holds.

#figure(caption: [Cost of taking over a server])[#table(columns: (auto, 1fr, auto),
  [Cost], [Easiest finding on the server], [Servers],
  ..((1, "In KEV, automatable, and gives total control"), (2, "In KEV, remote, needs no login and no user action"), (3, "Any other finding that can be attacked over the network")).map(((c, t)) => (str(c), t, str(net.servers.filter(x => x.stepCost == c).len()))).flatten())]

*Step 3: run the algorithms.* The network is loaded into GDS as a weighted, directed graph, and five algorithms run on it. Three more, which describe the network as a whole, are covered in the evaluation (@tab-gds).

#figure(caption: [GDS algorithms and what each one tells us])[#table(columns: (auto, 1fr, 1fr),
  [Algorithm], [How it works], [Question answered],
  [Dijkstra shortest path], [Grows outward from the internet, always extending the path with the lowest total cost], [What is the easiest attack path to each server?],
  [Betweenness centrality], [Counts how many of the cheapest paths between other nodes pass through a server], [Which servers are stepping stones?],
  [PageRank (personalised)], [Follows links at random from the internet, preferring easy ones, and restarts there with probability 0.15], [Where does an attack tend to arrive?],
  [Weakly connected components], [Groups servers that are linked in any direction, leaving the internet out], [Which servers share a network segment?],
  [Breadth-first search], [Lists what the internet can reach, repeated with one server removed each time], [What is protected if this server is fixed?])] <tab-algorithms>

For a server _v_, betweenness is the sum over all pairs of other nodes _s_ and _t_ of _σ_(_s_, _t_ | _v_) / _σ_(_s_, _t_), where _σ_(_s_, _t_) is the number of cheapest paths from _s_ to _t_ and _σ_(_s_, _t_ | _v_) is the number of those that pass through _v_. PageRank uses the inverse of the cost as the link weight, so easier steps are followed more often.

*Relation to the rules.* The analysis reads the decisions and never changes them. A priority still comes only from the sourced rules, so it stays explainable and the evaluation in Section 5 is unaffected. The analysis adds an order within a priority: when many findings are all P1, the team can start with the server that opens the most doors.

= Implementation

== Platform and architecture
VulnKB is a web-based system: a Flask application on top of a Neo4j knowledge base running in Docker.

#figure(caption: [System components])[#table(columns: (auto, auto, 1fr),
  [Part], [Technology], [Role],
  [Knowledge base], [Neo4j 2026.10.1 in Docker, n10s and GDS plugins], [Ontology, facts, remediation library, rules, decisions],
  [Rule source], [`rules/rules.yaml`], [The file the team edits; `vulnkb.load` rebuilds the graph from it],
  [Inference engine], [Python, `engine.py`], [Forward chaining, why, why-not, rule checks],
  [Access layer], [Python, `kb.py`], [Reads facts and rules from the graph, writes decisions back],
  [Network analysis], [GDS 2026.10.1, `network.py`], [Attack paths, centrality, segments],
  [User interface], [Flask web app, `app.py`], [Queue, case check, rule base, network, evaluation],
  [Evaluation], [Python, `evaluate.py`], [Runs held-out cases and computes metrics])]

After loading, a consistency check compares every relationship in the graph with the domain and range declared in the ontology. The graph holds 137 vulnerabilities, 14 servers, 201 findings and 131 remediation entries, and it passes the check.

== Integration of representation and reasoning
The engine does not hold rules in its own code. For each finding it runs a Cypher query that gathers the facts from the ontology-typed graph:
```
MATCH (v:Vulnerability)<-[:ofVulnerability]-(f:Finding)-[:onAsset]->(a:Asset)
OPTIONAL MATCH (v)-[:hasWeakness]->(w:Weakness)
RETURN f.id, v, a, collect(w.id) AS cwe,
       [(m:RemediationMethod)-[:addresses]->(v) | m] AS methods
```
It reads the `Rule` and `Condition` nodes the same way, runs the cycle, and writes a `Decision` node back with `firedRule`, `recommends` and `usesMethod` edges. The decision is then a graph that can be queried like any other knowledge, as @fig-neo4j shows.

#figure(shot("neo4j.jpg", w: 90%), caption: [One finding in Neo4j Browser: the vulnerability, the server, the decision and the rules behind it.]) <fig-neo4j>

== Worked example: input, processing, output
*Input.* CVE-2023-0568 (CVSS 8.1, not in KEV) on `web-01`, a network-facing cloud server with a public IP and no access limit.

#figure(caption: [Processing steps for the worked example])[#table(columns: (auto, auto, 1fr),
  [Rule], [Conclusion], [Reason],
  [S2], [rating = High], [CVSS 8.1 lies between 7.0 and 8.9],
  [E1], [exposure = High], [network-facing, public IP, no access limit],
  [T1], [impact = total], [confidentiality and integrity impact are both high],
  [X3], [automatable = no], [attack complexity is high, so X2 does not match],
  [R7], [priority = P2], [exposed, and the attack gives total control],
  [D2], [deadline = 14 days], [P2 deadline],
  [A1, A4], [patch; tighten security group], [a patch is in the library; the server is in the cloud])] <tab-worked>

*Output.* Priority P2 (High), fix within 14 days, upgrade PHP to at least 8.2.3, and limit inbound access until then. The same CVE on the isolated server `lab-01` gives P4 and "next system upgrade": same score, different answer.

#figure(shot("web.png", w: 80%), caption: [Case page for the worked example on `web-01`.])
#figure(shot("lab.png", w: 80%), caption: [The same vulnerability on the isolated server `lab-01`.])

== The queue, rule editor and what-if
The _Queue_ orders all 201 findings by priority and can be filtered by server. The _Rules_ page lets a user switch a rule off and see every finding decided again with no code change: without rule E2, 33 findings change priority. The _Case_ page offers _Why_, _Why not_ and _Try this context_.

#figure(shot("queue.png", w: 88%), caption: [The queue orders all 201 findings by priority.])
#figure(shot("rules.png", w: 88%), caption: [The rule base page. Switching a rule off decides every finding again.])

== Query examples and outputs
The queries below were run in Neo4j Browser on the loaded knowledge base. Each figure is a screenshot of the actual output; the query text in the figure header is shortened, so the full query is given above it.

#block(breakable: false)[
*Query 1: Which findings must be fixed first?* The knowledge base can be queried directly, not only through the web app. This query lists the most urgent findings with their deadlines.
```
MATCH (f:Finding)-[:hasDecision]->(d:Decision),
      (f)-[:ofVulnerability]->(v:Vulnerability),
      (f)-[:onAsset]->(a:Asset)
RETURN d.priority AS priority, d.deadline AS deadline,
       v.id AS cve, v.cvss AS cvss, v.inKEV AS kev, a.id AS server
ORDER BY priority, cvss DESC
LIMIT 8
```
#figure(shot("query1.png", w: 100%), caption: [Output of query 1: which findings must be fixed first.])
]
Every result is P1 with a three-day deadline, and every one is in KEV. Several CVEs appear on more than one server because each server is decided separately.

#block(breakable: false)[
*Query 2: One CVE on different servers.* This query shows the same vulnerability on every server that runs PHP, with the context facts and the decision for each.
```
MATCH (v:Vulnerability {id: 'CVE-2023-0568'})<-[:ofVulnerability]-(f:Finding)
      -[:onAsset]->(a:Asset), (f)-[:hasDecision]->(d:Decision)
RETURN a.id AS server, a.networkFacing AS facing, a.ipType AS ip,
       a.accessLimit AS access, d.exposure AS exposure,
       d.priority AS priority, d.deadline AS deadline
ORDER BY priority
```
#figure(shot("query2.png", w: 100%), caption: [Output of query 2: one CVE on different servers.])
]
The two public, network-facing servers get exposure High and P2. The isolated lab server gets exposure Low and P4, so the same CVSS score of 8.1 leads to different deadlines.

#block(breakable: false)[
*Query 3: Why was this decision made?* Each `Decision` node is linked to the rules that produced it through `firedRule` edges, which record the firing order. Following those edges gives the explanation of the worked example in Section 4.3.
```
MATCH (d:Decision {id: 'D-CVE-2023-0568@web-01'})-[fr:firedRule]->(r:Rule)
      -[:cites]->(s:Source)
RETURN fr.order AS step, r.id AS rule, r.stage AS stage,
       r.attribute + ' = ' + toString(r.value) AS conclusion, s.id AS source
ORDER BY step
```
#figure(shot("query3.png", w: 100%), caption: [Output of query 3: why was this decision made.])
]
The eight rules fire stage by stage, from rating to action, and each one cites its source. The web app's _Why_ view is built from the same edges; each rule also stores a plain-language reason (`because`).

#block(breakable: false)[
*Query 4: A rule stored as data.* Rules are nodes, not code. This query returns rule E1 with its conditions and its source as a graph.
```
MATCH p = (s:Source)<-[:cites]-(r:Rule {id: 'E1'})-[:hasCondition]->(c:Condition)
RETURN p
```
#figure(shot("query4.png", w: 100%), caption: [Output of query 4: a rule stored as data.])
]
E1 has three `Condition` nodes (`networkFacing`, `ipType`, `accessLimit`) and cites BOD 26-04. Switching a rule off or changing a condition changes the graph, and the engine reads the new version on the next run.

#block(breakable: false)[
*Query 5: What should be done?* This query returns the actions and the patch recommended for the worked example.
```
MATCH (d:Decision {id: 'D-CVE-2023-0568@web-01'})
OPTIONAL MATCH (d)-[:usesMethod]->(m:RemediationMethod)
WITH d, collect(m.summary) AS fixes
OPTIONAL MATCH (d)-[:recommends]->(c:Control)
RETURN d.priority AS priority, d.deadline AS deadline,
       fixes, collect(c.id) AS actions
```
#figure(shot("query5.png", w: 100%), caption: [Output of query 5: what should be done.])
]
The answer matches @tab-worked: upgrade PHP to 8.2.3 or later within 14 days, and tighten the cloud security group until then.

#block(breakable: false)[
*Query 6: Workload per server.* An aggregate query counts the decisions on each server by priority.
```
MATCH (a:Asset)<-[:onAsset]-(:Finding)-[:hasDecision]->(d:Decision)
RETURN a.id AS server, count(*) AS findings,
       sum(CASE d.priority WHEN 'P1' THEN 1 ELSE 0 END) AS P1,
       sum(CASE d.priority WHEN 'P2' THEN 1 ELSE 0 END) AS P2,
       sum(CASE d.priority WHEN 'P3' THEN 1 ELSE 0 END) AS P3,
       sum(CASE d.priority WHEN 'P4' THEN 1 ELSE 0 END) AS P4
ORDER BY P1 DESC, P2 DESC
LIMIT 8
```
#figure(shot("query6.png", w: 100%), caption: [Output of query 6: workload per server.])
]
forms-01 has the most P1 findings. lab-01 has the most findings overall, but almost half of them are P4 because the server is isolated.

== Network analysis: queries and results
The module `network.py` runs the five algorithms after the rules have finished, and again whenever a rule is switched on or off. The same steps can be run by hand in Neo4j Browser. The main queries are shown here; the others are in Appendix E.

#block(breakable: false)[
*Load the network into GDS.* The projection holds 15 nodes (14 servers and the internet) and #net.links.len() links: #raw-links.len() between servers and #(net.links.len() - raw-links.len()) from the internet. The first line removes an older copy, so the query can be repeated.
```
CALL gds.graph.drop('net', false) YIELD graphName AS old
WITH count(*) AS dropped
CALL gds.graph.project('net', ['Asset', 'EntryPoint'],
  {canReach: {properties: ['cost', 'ease']}})
YIELD graphName, nodeCount, relationshipCount
RETURN graphName, nodeCount, relationshipCount
```
#figure(shot("gds1.png"), caption: [The network loaded into GDS.])
]
#block(breakable: false)[
*Easiest attack path to each critical server (Dijkstra).*
```
MATCH (e:EntryPoint {id: 'internet'})
CALL gds.allShortestPaths.dijkstra.stream('net',
  {sourceNode: e, relationshipWeightProperty: 'cost'})
YIELD targetNode, totalCost, nodeIds
WITH gds.util.asNode(targetNode) AS a, totalCost, nodeIds
WHERE a.criticality = 'high'
RETURN a.id AS server, totalCost AS cost,
       [n IN nodeIds | gds.util.asNode(n).id] AS path
ORDER BY cost DESC, server
```
#figure(shot("gds2.png"), caption: [Cheapest attack path from the internet to each high-criticality server.])
The academic database db-01 is not exposed, yet it is only two steps from the internet. The path through lms-01 costs the same as the one through forms-01; GDS returns one of them.
]
#block(breakable: false)[
*Stepping stones (betweenness centrality).*
```
CALL gds.betweenness.stream('net', {relationshipWeightProperty: 'cost'})
YIELD nodeId, score
WITH gds.util.asNode(nodeId) AS a, score
WHERE a:Asset AND score > 0
RETURN a.id AS server, a.name AS name, a.criticality AS criticality,
       score AS betweenness
ORDER BY betweenness DESC, server
```
#figure(shot("gds3.png"), caption: [Servers that lie on the cheapest paths between others.])
]

The _Network_ page of the web application draws the network, marks the easiest path to a chosen server, and links each step to the CVE that makes it possible.

#figure(shot("network.png", w: 92%), caption: [The Network page, with the easiest attack path to the academic database.])

#figure(caption: [Results of the network analysis, ordered by betweenness])[#table(columns: (auto, auto, auto, auto, auto, auto, auto, 1fr),
  [Server], [Criticality], [P1], [Attack cost], [Betweenness], [PageRank], [Segment], [Fixing it protects],
  ..net.servers.map(x => (x.id, x.criticality, str(x.p1), if x.attackCost == none { "–" } else { str(int(x.attackCost)) }, str(x.betweenness), str(calc.round(x.pageRank, digits: 3)), str(x.segment), if x.cutsOff.len() == 0 { "–" } else { x.cutsOff.join(", ") })).flatten())] <tab-network>

@tab-network shows four things that the priorities alone do not:
- *The VPN gateway deserves early attention.* vpn-01 has only two P1 findings, while forms-01 has nine. But vpn-01 has the highest betweenness, and fixing it cuts the attacker off from four servers, including the virtualisation manager.
- *No single fix protects the database.* No server has db-01 in its last column, because there are three ways in: through forms-01, through lms-01, and through vpn-01 and then vc-01. All three have to be closed.
- *Attacks tend to arrive at shared services.* cache-01 and mail-01 have the highest PageRank because several servers connect to them.
- *Segmentation works.* lab-01 forms its own segment and cannot be reached from the internet. It still has four P1 findings, because the directive ranks some known exploited flaws as urgent wherever they are.

Here "fixing" a server means that it can no longer be taken over, so all its remotely exploitable findings are closed.

== Running and demonstrating the system
The project runs with `docker compose up -d`, then `python -m vulnkb.load` and `python -m vulnkb.app` (Appendix B). A five-minute demo script is in the repository README: queue, one case with graph and rules, the same CVE on a different server, a what-if on `accessLimit`, switching off rule E2, the Neo4j graph view, the network analysis, and the evaluation page.

= Evaluation

== Test design and how it represents the domain
The test set has #res.n cases. Each is a held-out CVE placed on one randomly chosen server that runs the affected product. No CVE appears twice and none was used to write rules. The set covers all four priorities (#res.reference_mix.P1 P1, #res.reference_mix.P2 P2, #res.reference_mix.P3 P3 and #res.reference_mix.P4 P4) and includes #res.kev_cases known exploited CVEs, so it exercises exposed and isolated servers, exploited and unexploited flaws.

*Reference.* The correct priority comes from the BOD 26-04 decision table, which CERT/CC also publishes as an SSVC table. Its inputs are KEV status, CISA analysts' labels for each CVE, and whether the server is publicly exposed. The rule file was frozen and its SHA-256 hash recorded before the held-out run (`evaluation/frozen.txt`). Afterwards the priority rules were renamed from P1–P11 to R1–R11, and a re-run gave a byte-identical `cases.csv`.

*Metrics.* Agreement (accuracy) with a 95% interval, Cohen's kappa, macro F1, and counts of errors in each direction: "too late" (ranked below the reference, the dangerous direction) and "too early". Paired comparisons use the exact McNemar test.

*Baselines.* Three simpler versions: the CVSS rating alone, VulnKB with every server treated as public (no server context), and VulnKB with only the proposal's original network-facing and IP-type facts.

== Results
#figure(image("img/agreement.png", width: 92%), caption: [Agreement with the BOD 26-04 reference on #res.n held-out cases.])

#let names = (vulnkb: "VulnKB", proposal_context: "VulnKB, proposal facts only", no_context: "VulnKB, no server context", cvss_only: "CVSS rating only")
#figure(caption: [Results on the held-out cases, against BOD 26-04])[#table(columns: (1fr, auto, auto, auto, auto, auto, auto),
  [Method], [Agreement], [95% interval], [Kappa], [Macro F1], [Too late], [Too early],
  ..names.pairs().map(((k, n)) => { let s = res.against_bod.at(k); (n, pct(s.agreement), pct0(s.ci95.at(0)) + "–" + pct0(s.ci95.at(1)), n2(s.kappa), n2(s.macro_f1), str(s.too_late), str(s.too_early)) }).flatten())]

VulnKB agrees with the reference on *#vk.correct of #vk.n cases (#pct(vk.agreement))*, above the 80% target. The interval reaches down to #pct0(vk.ci95.at(0)), so a different sample could fall below the target. CVSS alone reaches #pct(base.agreement). The difference is significant (exact McNemar test, p < 0.001): VulnKB is right and CVSS wrong in #res.mcnemar_vs_cvss_only.only_first cases, and the reverse in #res.mcnemar_vs_cvss_only.only_second. Removing the server context lowers agreement to #pct(res.against_bod.no_context.agreement), which supports the project's main claim: context, more than the score, decides what to fix first.

#figure(caption: [Confusion matrix. Rows are the reference, columns are VulnKB.])[#table(columns: 5, align: center,
  [Reference], [P1], [P2], [P3], [P4],
  ..("P1", "P2", "P3", "P4").enumerate().map(((i, p)) => (strong(p), ..vk.confusion.at(i).enumerate().map(((j, n)) => if i == j { strong(str(n)) } else { str(n) }))).flatten())]

Every miss is one level away from the reference. VulnKB ranked #vk.too_late cases too late, the more dangerous error, against #base.too_late for CVSS alone, and #vk.too_early too early.

== Error analysis
#figure(caption: [All cases where VulnKB differs from the reference])[#table(columns: (1fr, auto, auto, auto),
  [Case], [Reference], [VulnKB], [Cause],
  ..cases.filter(c => c.reference != c.vulnkb).map(c => (c.case, c.reference, c.vulnkb, if c.wrong_facts == "" { "rule R10" } else { c.wrong_facts + " inferred wrongly" })).flatten())]

- *Inferred facts (8 cases).* VulnKB infers automatability and impact from the CVSS vector. Each inference matches CISA's analysts in #pct(res.derived_fact_accuracy.automatable) of cases. A vector sometimes cannot show whether an attack can be scripted; that may depend on details found only in the advisory.
- *Rule R10 (2 cases).* This is a deliberate team rule. BOD 26-04 does not consider criticality, so these count as misses, but they are intended.

== Other validation
- *Rule correctness.* Given CISA's own labels, the priority rules reproduce all 16 rows of the BOD 26-04 table, and every one of the #rb.rules.len() rules can fire.
- *Automated tests.* 26 tests cover rating boundaries, access paths, missing patches, conflict resolution, explanations and the network analysis. All pass.
- *Network analysis.* The tests compute the result of all eight graph algorithms a second time in plain Python, without GDS, and compare them for every server. All values agree. For Louvain, whose groups can be hard to reproduce by hand, the tests check the modularity value and that moving any single server to another group does not raise it. After GDS was added, all 201 decisions and the held-out results were identical to those before it. This shows that the calculations are right; it does not show that the simulated network resembles a real one.
- *Cases outside KEV.* KEV status is an input to both VulnKB and the reference, which helps agreement. On the #res.against_bod_non_kev.vulnkb.n cases outside KEV, VulnKB agrees in #pct(res.against_bod_non_kev.vulnkb.agreement) of them against #pct(res.against_bod_non_kev.cvss_only.agreement) for CVSS alone.
- *Second reference.* Against the SSVC Deployer tree, VulnKB agrees in only #pct(res.against_deployer.vulnkb.agreement) of cases. The two expert frameworks themselves disagree often, because the Deployer tree weighs criticality and rates most cases as _scheduled_. VulnKB follows BOD 26-04, so its results should be read against that policy.

== Results of the graph algorithms
Five algorithms support the analysis in the web application. Three more were run to describe the network as a whole; they are not stored or used by the application. *Louvain* groups servers that have more links to each other than chance would give. *Degree centrality* counts the direct links of a server. *Jaccard similarity* divides the software two servers share by all the software found on either of them.

#let sh = net.shape
#let top(k) = net.servers.sorted(key: x => -x.at(k)).first()
#let db = net.servers.find(x => x.id == "db-01")
#let vpn = net.servers.find(x => x.id == "vpn-01")
#let hub = sh.degree.pairs().first()
#let alike = sh.similar.first()
#let score(k) = n2(fo.methods.at(k).mean)
#figure(caption: [Results of the eight graph algorithms. The score is the mean number of servers still reachable when servers are fixed in that order; lower is better.])[#table(columns: (auto, 1fr, 1fr, auto),
  [Algorithm], [Main result], [What it means], [Score],
  [Dijkstra], [db-01 is reached at cost #db.attackCost, by #db.attackPath.join(" → ")], [The internal database is two steps from the internet], score("attackCost"),
  [Betweenness], [#top("betweenness").id is highest, with #d1(top("betweenness").betweenness)], [The VPN gateway is the main stepping stone], score("betweenness"),
  [Breadth-first search], [Fixing vpn-01 cuts off #vpn.cutsOff.join(", ")], [No other single fix protects more servers], score("cutsOff"),
  [PageRank], [#top("pageRank").id is highest, with #calc.round(top("pageRank").pageRank, digits: 3)], [Attacks tend to arrive at the session cache], score("pageRank"),
  [Connected components], [One segment of #net.servers.filter(x => x.segment == 1).len() servers; blog-01 and lab-01 stand alone], [Most servers share one network], [–],
  [Louvain], [#sh.communities.filter(c => c.len() > 1).map(c => c.join(", ")).join("; "). Modularity #n2(sh.modularity)], [The large segment has three groups, which are natural places to separate the network], [–],
  [Degree], [#hub.at(0) has the most links: #hub.at(1)], [The most connected server is not the main stepping stone], [–],
  [Jaccard], [#alike.a and #alike.b are most alike: #alike.jaccard], [They share software, and therefore CVEs], [–])] <tab-gds>

These results have no expert reference, so they are judged in two ways: by recomputing them without GDS, as described above, and by comparing the methods that give a ranking on a shared task, which follows.

== Comparison of fixing orders
The GDS algorithms answer different questions, so they cannot be compared by accuracy. They can be compared on a shared task: *in which order should the servers be fixed?* Servers were fixed one at a time in the order each method gives. After each fix, the servers that an attacker could still reach from the internet were counted, so lower is better. The measure was chosen before the comparison was run.

- *Orders from GDS:* highest betweenness, highest PageRank, lowest attack cost (from Dijkstra), and most servers cut off (from breadth-first search). Connected components give no ranking.
- *Orders without GDS:* most P1 findings, and highest CVSS score.
- *Reference points:* a random order, and the best possible result, found by trying every set of servers.

Ties were broken at random 2,000 times and averaged. Each order is calculated once at the start and not updated after a fix.

#figure(image("img/fixbar.png", width: 92%), caption: [Servers an attacker can still reach, averaged over all 14 fixes. Shorter is better. Blue orders use the network, grey ones do not.]) <fig-fixbar>

*The main result: fix the servers that are easiest to attack first.* All four orders that use the network do better than a random order, while CVSS and the number of P1 findings are about as good as random (@fig-fixbar). No order can score below #d1(fo.best.mean). @fig-fixorder shows the same comparison step by step.

#figure(image("img/fixorder.png", width: 88%), caption: [Servers still reachable from the internet after each fix. Lower is better. The black line is the limit, not a method.]) <fig-fixorder>

#figure(caption: [Servers still reachable, of 13 at the start. The mean covers all 14 fixes.])[#table(columns: (1fr, auto, auto, auto, auto, auto),
  [Fixing order], [1 fix], [3 fixes], [5 fixes], [Mean], [Mean, altered networks],
  ..fo.methods.values().sorted(key: m => m.mean).map(m => (m.name, d1(m.curve.at(1)), d1(m.curve.at(3)), d1(m.curve.at(5)), n2(m.mean), n2(m.variant_mean))).flatten(),
  emph[Best possible], d1(fo.best.curve.at(1)), d1(fo.best.curve.at(3)), d1(fo.best.curve.at(5)), n2(fo.best.mean), [–])] <tab-fixorder>

- *Attack cost gives the best order overall.* It fixes the servers that are easiest to enter from the internet first, which closes the ways in. After six fixes, one server is still reachable.
- *Betweenness finds the best first fix, then stalls.* Fixing vpn-01 leaves 8 servers reachable, which no other single fix can improve on. The next two servers in its order, vc-01 and ci-01, are already cut off by then, so fixing them changes nothing.
- *Counting P1 findings does no better than a random order.* It says how much urgent work a server has, not what lies behind it. This does not affect the priority of each finding, which was tested separately above.

*Does the result depend on the assumed network?* The comparison was repeated on #fo.variants altered networks, each with about 20% of the links between servers removed and the same number added at random. Attack cost gave a better mean than betweenness in #pct(fo.methods.attackCost.beats.betweenness) of them and than counting P1 findings in #pct(fo.methods.attackCost.beats.p1). The order of the other GDS methods changed: betweenness beat PageRank in only #pct(fo.methods.betweenness.beats.pageRank).

The comparison has two limits. It counts every server as one fix, although some have far more findings to close than others. It also uses the simulated servers and cost levels, so it compares the methods and does not predict results on a real network.

== Validation by domain experts and people
This validation has not been done. The plan is for each team member to label the cases alone, without opening VulnKB, in one column of `evaluation/label_sheet.csv`, then to run `python -m vulnkb.labelling score` to obtain Cohen's kappa between people and against VulnKB. The sheet currently holds 60 blank cases. No security professional has reviewed the rules. Until then, the expert framework (BOD 26-04) serves as the only validation reference.

== Limitations
- *Simulated servers.* The team wrote both the server facts and the statement of which servers are publicly exposed, so exposure was always inferred correctly. The added `publishedBy` and `accessLimit` facts were tested on the same 14 servers that inspired them. With the proposal's facts alone, agreement is #pct(res.against_bod.proposal_context.agreement). Real servers may fall between that figure and #pct(vk.agreement).
- *Simulated network.* The links between servers and the three cost levels are assumptions of the team. The results in @tab-network show what the method can tell, not facts about a real network, and they have no expert reference to compare with.
- *Shared source.* The priority rules and the reference both come from BOD 26-04. The test measures how well VulnKB applies that policy with incomplete facts, not whether the policy is right.
- *Sample.* KEV entries are over-represented (#res.kev_cases of #res.n), so the agreement rate does not describe a typical scanner report. With 60 cases the interval is wide.
- *Versions.* A finding is created when a server runs the affected product; installed versions are not compared with affected ranges.
- *Library.* Remediation entries come from NVD links and version ranges and need a check against the vendor advisory before real use.

== Possible improvements
- Use CISA's published labels when they exist, and infer them only when they do not.
- Import servers, findings and network links from a real scanner, asset inventory and firewall configuration.
- Recalculate the fixing order after each fix, and weigh each fix by the work it needs.
- Ask a security practitioner to review the cost levels, or base them on exploit prediction scores.
- Compare installed versions with affected ranges.
- Attach a confidence level to inferred facts and ask the analyst when it is low.
- Complete the human labelling study and have the rules reviewed by a security practitioner.

= Conclusion
VulnKB turns a CVE and a server's context into a priority, a deadline and an explained set of actions. It combines an OWL ontology with #rb.rules.len() sourced rules in one Neo4j graph, and a purpose-built forward-chaining engine explains each result. Graph Data Science adds a view of the whole network: attack paths, stepping stones and segments. In a simulated comparison, fixing the servers with the lowest attack cost first protected the network faster than counting urgent findings. On #res.n unseen vulnerabilities it agreed with CISA's current directive in #pct(vk.agreement) of cases, against #pct(base.agreement) for CVSS alone, and it never missed by more than one level. The main open points are validation by people and a trial on real servers.

#heading(numbering: none)[References]
#set par(justify: false)
#bibliography("refs.yml", title: none, style: "ieee", full: true)

#heading(numbering: none)[Appendix A: Rule base]
#set table(inset: (x: 5pt, y: 3pt))
#table(columns: (auto, 1fr, auto, auto, auto),
  [Rule], [IF], [THEN], [Salience], [Source],
  ..rb.rules.map(r => (r.id, if r.at("if").len() == 0 { emph[otherwise] } else { r.at("if").join(" AND ") }, r.then, str(r.salience), r.source)).flatten())

#set table(inset: (x: 5pt, y: 4pt))
#heading(numbering: none)[Appendix B: Running the system]
Docker Desktop and Python 3.10 or later are needed. Run these in the project folder (PowerShell).
```
docker compose up -d
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m vulnkb.load               (build the knowledge base)
.venv\Scripts\python -m vulnkb.app                (http://127.0.0.1:5070)
.venv\Scripts\python -m unittest                  (26 tests)
.venv\Scripts\python -m vulnkb.network            (network analysis with GDS)
.venv\Scripts\python -m vulnkb.compare            (comparison of fixing orders)
.venv\Scripts\python -m vulnkb.evaluate heldout   (evaluation)
```
The Neo4j Browser is at http://localhost:7476 (connect to `localhost:7689`).

#heading(numbering: none)[Appendix C: Evaluation page of the system]
#figure(shot("evalpage.png", w: 95%), caption: [The evaluation page of the web application.])

#heading(numbering: none)[Appendix D: Full ontology]
#figure(image("img/ontology_full.png", width: 100%), caption: [All 16 classes and 13 object properties. A dashed arrow means "is a kind of" (`rdfs:subClassOf`), so `canReach` appears once, on _NetworkNode_.])

#figure(caption: [The 16 classes])[#table(columns: (auto, auto, 1fr),
  [Class], [Subtype of], [Meaning],
  [Vulnerability], [–], [A publicly known vulnerability identified by a CVE ID.],
  [ExploitedVulnerability], [Vulnerability], [A vulnerability listed in the CISA Known Exploited Vulnerabilities catalogue.],
  [Weakness], [–], [A CWE weakness type.],
  [Product], [–], [Software that can run on an asset.],
  [NetworkNode], [–], [Anything a network connection can start from or arrive at.],
  [EntryPoint], [NetworkNode], [Where an attacker starts, such as the internet.],
  [Asset], [NetworkNode], [A server owned by the organisation, with its context.],
  [Finding], [–], [One vulnerability present on one asset: the case to decide.],
  [RemediationMethod], [–], [An entry in the remediation library.],
  [Patch], [RemediationMethod], [A fixed version to install.],
  [Workaround], [RemediationMethod], [A vendor mitigation to use when there is no patch.],
  [Control], [–], [A general action or compensating control, independent of any one CVE.],
  [Rule], [–], [An IF-THEN production rule.],
  [Condition], [–], [One IF part of a rule.],
  [Source], [–], [The document a rule is based on.],
  [Decision], [–], [The stored result of inference for one finding.],)]

#figure(caption: [The 13 relations (object properties)])[#table(columns: (auto, auto, auto, 1fr),
  [Relation], [From], [To], [Meaning],
  [ofVulnerability], [Finding], [Vulnerability], [Which CVE the finding is about],
  [onAsset], [Finding], [Asset], [Which server it is on],
  [runs], [Asset], [Product], [Software installed on the server],
  [affects], [Vulnerability], [Product], [Software the CVE affects],
  [hasWeakness], [Vulnerability], [Weakness], [Type of flaw (CWE)],
  [addresses], [RemediationMethod], [Vulnerability], [Fix available for the CVE],
  [hasCondition], [Rule], [Condition], [IF parts of the rule],
  [cites], [Rule], [Source], [Document the rule comes from],
  [hasDecision], [Finding], [Decision], [Result for the finding],
  [firedRule], [Decision], [Rule], [Rules that led to the decision],
  [recommends], [Decision], [Control], [General action to take],
  [usesMethod], [Decision], [RemediationMethod], [Patch or workaround to apply],
  [canReach], [NetworkNode], [NetworkNode], [Can open a network connection],)]

#heading(numbering: none)[Appendix E: Further queries and results]
Sections 4.5 and 4.6 show the queries for the decisions, the attack paths and the stepping stones. This appendix gives the remaining ones. Each can be copied into Neo4j Browser. Paste and run one query at a time. PageRank and connected components need the graph `net`, which is loaded in Section 4.6. BFS, Louvain, degree and Jaccard load their own graph and can be run in any order.

#let extra = json("queries.json")
#let query(q) = block(breakable: false, width: 100%)[
  *#q.title#if not q.title.ends-with("?") [.]* #q.note
  #raw(q.code, block: true)
  #figure(shot(q.image, w: q.width * 1%), caption: [Result: #q.title])
]
#heading(level: 2, numbering: none, outlined: false)[Knowledge base]
#for q in extra.filter(q => q.section == "kb") { query(q) }
#heading(level: 2, numbering: none, outlined: false)[Network]
#for q in extra.filter(q => q.section == "net") { query(q) }
