// VulnKB final report. Numbers and the rule table are read from the project files.
// Compile from the project folder:  .venv/Scripts/python report/build.py
#let res = json("/evaluation/results.json")
#let rb = yaml("/rules/rules.yaml")
#let assets = json("/data/assets.json")
#let cases = csv("/evaluation/cases.csv", row-type: dictionary)
#let vk = res.against_bod.vulnkb
#let base = res.against_bod.cvss_only
#let pct(x) = str(calc.round(x * 100, digits: 1)) + "%"
#let pct0(x) = str(calc.round(x * 100)) + "%"
#let n2(x) = { let s = str(calc.round(x, digits: 2)); if s.len() == 3 { s + "0" } else { s } }

#set document(title: "VulnKB Final Project Report")
#set page(paper: "a4", margin: (x: 20mm, y: 20mm), footer: context align(center, text(9pt, counter(page).display("1"))))
#set text(font: "Times New Roman", size: 11pt)
#set par(justify: true)
#set heading(numbering: "1.1")
#show heading.where(level: 1): it => { if it.body != [Conclusion] { pagebreak(weak: true) }; block(above: 18pt, below: 10pt, text(16pt, it)) }
#show heading.where(level: 2): set text(12.5pt)
#show raw.where(block: true): it => block(width: 100%, stroke: 0.5pt + gray, inset: 7pt, breakable: false, text(8.5pt, it))
#show raw.where(block: false): it => text(font: "Times New Roman", size: 11pt, emph(it.text))
#set table(stroke: (x, y) => (bottom: if y == 0 { 0.8pt } else { 0.3pt + gray }), inset: (x: 5pt, y: 4pt), align: left)
#show table.cell.where(y: 0): strong
#show table: set par(justify: false)
#show figure.where(kind: table): set figure.caption(position: top)
#show figure.where(kind: table): set block(breakable: false)
#let shot(f, w: 100%) = block(stroke: 0.5pt + gray, image("img/" + f, width: w))

#page(footer: none, align(center + horizon)[
  #image("img/Lambang-ITS.png", width: 4cm)
  #v(16pt)
  #text(26pt, weight: "bold")[VulnKB]
  #v(2pt)
  #text(14pt)[A knowledge-based decision support system for \ context-aware vulnerability remediation]
  #v(18pt)
  Knowledge-Based Systems: Final Project Report
  #v(18pt)
  #table(columns: 2, stroke: none, align: left, inset: 3pt,
    table.cell(y: 1)[Fadhil Revinno Hairiman], table.cell(y: 1)[5025231002],
    table.cell(y: 2)[Isabel Hayaaulia Ismail], table.cell(y: 2)[\[NRP\]],
    table.cell(y: 3)[Ardian Saptaguna Yudistira], table.cell(y: 3)[\[NRP\]],
    table.cell(y: 4)[Muhammad Umar Rusjanto], table.cell(y: 4)[\[NRP\]])
  #v(18pt)
  Institut Teknologi Sepuluh Nopember \ December 2026
])

#outline(depth: 2)

= Introduction

== Problem
Security scanners report far more vulnerabilities than a team can fix at once. Most teams sort them by CVSS score, which measures how severe a flaw is in general. It does not say how risky the flaw is on a particular server.

The same flaw can need two different answers. CVE-2023-0568 is a PHP flaw with a CVSS score of 8.1. On a public web server it should be fixed within days. On an isolated lab server it can wait for the next upgrade. Today that judgement sits in analysts' heads, so decisions differ from person to person.

== Why a knowledge-based approach
- *The knowledge already exists as rules.* CISA and CERT/CC publish decision tables written by experts. They translate directly into IF--THEN rules.
- *The answer must be explained.* An administrator who is told to take a server down within three days will ask why. A rule trace answers that.
- *Policy changes.* CISA replaced its patching directives in June 2026, during this course year. With rules stored as data, we changed the rules and left the program alone.
- *There is little labelled data.* We know of no public dataset that pairs vulnerabilities with server context and the right deadline, so a learned model would have nothing to train on.

== Objectives and scope
VulnKB takes a vulnerability and a server, and returns a priority, a deadline, the actions to take and the reasons. The objectives are to:
+ model vulnerabilities, servers and fixes in one ontology;
+ hold a remediation library that maps each CVE to a fix;
+ encode the decision knowledge as rules that each cite a source;
+ explain every decision, including why a higher priority was not given;
+ agree with an expert framework on at least 80% of unseen cases.

VulnKB does not scan systems or install patches. It assumes a scanner has already confirmed that the server is affected. The servers are simulated; the vulnerability data is real.

= Dataset and knowledge sources

== Sources
#figure(caption: [Knowledge sources])[#table(columns: (auto, 1fr, 1fr),
  [Source], [What it provides], [Used for],
  [NVD], [CVSS score and vector, CWE, fixed versions, advisory links], [Vulnerability facts, remediation library],
  [CISA KEV], [Vulnerabilities exploited in the wild], [The `inKEV` fact],
  [CISA BOD 26-04], [Decision table with four deadlines], [Priority and deadline rules; main test reference],
  [SSVC (CERT/CC)], [Definitions of exposure, automatable and technical impact; Deployer tree], [Exposure and attack rules; second test reference],
  [NIST SP 800-40r4], [Patching, workarounds, isolation], [Action rules],
  [CISA Vulnrichment], [CISA analysts' SSVC labels for each CVE], [Testing only],
  [Project team], [14 simulated servers and their context], [Asset facts])]

The proposal planned to use BOD 22-01. CISA revoked it, together with BOD 19-02, on 10 June 2026 and replaced both with BOD 26-04 @bod. The new directive suits this project better. It decides on public exposure, KEV status, automatability and technical impact, so server context is part of the official policy.

== Acquisition
+ *Download.* `fetch.py` asked NVD for all CVEs of 16 server products and kept those with both a CVSS v3 score and a CISA label. This gave 1,275 CVEs, retrieved on 18 December 2026.
+ *Selection.* `select.py` drew up to 4 KEV and 6 other CVEs per product at random with a fixed seed. This gave 137 CVEs, 43 of them in KEV. We took extra KEV entries on purpose, because they are rare but matter most.
+ *Split.* Each group was halved by CVE: 67 for development and 70 held out. We split before looking at any label.
+ *Rules.* We took rules from the documents above and checked them against the development half only.

CISA's labels are kept in a separate file that the system never loads. VulnKB has to infer automatability and impact by itself, as an analyst would for a new CVE.

== Data samples
#figure(caption: [Example vulnerability facts])[#table(columns: (auto, auto, auto, auto, auto, 1fr),
  [CVE], [Product], [CVSS], [KEV], [Weakness], [Vector],
  [CVE-2024-4577], [PHP], [9.8], [yes], [CWE-78], [AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H],
  [CVE-2023-0568], [PHP], [8.1], [no], [CWE-131, CWE-770], [AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H],
  [CVE-2023-43494], [Jenkins], [4.3], [no], [none listed], [AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N])]

#figure(caption: [The 14 simulated servers])[#table(columns: (auto, auto, auto, auto, auto, auto, 1fr),
  [Server], [Network-facing], [IP], [Hosting], [Published by], [Access limit], [Criticality],
  ..assets.map(a => (a.id, if a.networkFacing { "yes" } else { "no" }, a.ipType, a.hosting, a.publishedBy, a.accessLimit, a.criticality)).flatten())]

= Method

== Two knowledge representations
*An ontology describes what exists.* It is written in OWL and opens in Protégé. It defines 14 classes, 12 object properties and the main data properties. Subclasses capture distinctions the rules need, such as `Patch` and `Workaround` under `RemediationMethod`.

*Production rules describe what to decide.* Rules are easier for a team to read and edit than OWL axioms. They also support defaults, such as "otherwise the priority is P4", which OWL's open-world logic does not.

Both are stored in one Neo4j graph. The ontology is loaded with the neosemantics (n10s) plugin. Findings, rules and decisions are nodes too, so a decision links to the exact rules that produced it.

#figure(image("img/ontology.png", width: 100%), caption: [Main classes and relationships. Orange marks the case and its result; blue marks the rule base.])

== Rule base
The rule base has #rb.rules.len() rules in six stages. Each stage uses the results of the stages before it. The proposal planned 20--30 rules; the attack stage, which BOD 26-04 made necessary, accounts for the extra ones. The full list is in Appendix A.

#figure(caption: [Stages of reasoning])[#table(columns: (auto, auto, 1fr),
  [Stage], [Rules], [Question answered],
  [1. Rating], [S1--S4], [How severe is the flaw in general?],
  [2. Exposure], [E1--E4], [Who can reach the server?],
  [3. Attack], [X1--X3, T1--T2], [Can the attack be automated? Does it give total control?],
  [4. Priority], [R1--R11], [How urgent is it here?],
  [5. Deadline], [D1--D4], [By when must it be fixed?],
  [6. Action], [A1--A7], [What should be done, now and later?])]

Two examples:
```
E1  IF networkFacing = true AND ipType = public AND accessLimit = none
    THEN exposure = High                                  (BOD 26-04)

R7  IF exposure = High AND impact = total
    THEN priority = P2                                    (BOD 26-04)
```

*What changed from the draft rules.* The priority rules now follow BOD 26-04, not the thresholds sketched in the proposal. Hosting no longer raises the priority; it selects the right control, a cloud security group or an on-premises firewall. Development tests also showed that network-facing and IP type cannot describe a private server behind a reverse proxy, or a public one behind an allow-list. We added two facts for this, `publishedBy` and `accessLimit`.

== Inference
The engine chains forward:
+ *Match.* Find every rule whose conditions all hold.
+ *Select.* Pick the one with the highest salience, then the one with the most conditions.
+ *Act.* Add its conclusion to working memory, and repeat until no rule matches.

An attribute keeps the first value it receives, so the strongest rule wins, and later rules are recorded as overridden. Defaults have an empty condition list and the lowest salience of their stage. Before loading, a checker rejects a rule base with duplicate rules, unknown facts, missing sources or a rule that could fire before its inputs are ready.

The proposal named Experta as the engine. Experta is no longer maintained and fails to start on Python 3.10 or later. We wrote a small engine instead, about 120 lines, which reads its rules from Neo4j.

== Explanation
- *Why* walks back from the deadline and keeps only the rules it depends on.
- *Why not* lists, for the next higher priority, the conditions that were not met.
- *What if* repeats the inference with a changed server context and compares the results.

= Implementation

== Architecture
#figure(caption: [System components])[#table(columns: (auto, auto, 1fr),
  [Part], [Technology], [Role],
  [Knowledge base], [Neo4j 2026.10.1 in Docker, n10s], [Ontology, facts, library, rules, decisions],
  [Rule source], [`rules/rules.yaml`], [Where the team edits the rules],
  [Inference engine], [Python, `engine.py`], [Forward chaining, why, why not, rule checks],
  [Access layer], [Python, `kb.py`], [Reads facts and rules, writes decisions back],
  [User interface], [Flask web application], [Queue, case check, rule base, evaluation])]

After loading, a consistency check compares every relationship in the graph with the domain and range in the ontology. The graph holds 137 vulnerabilities, 14 servers, 201 findings and 131 library entries, and passes the check.

== From facts to decision
The engine gets the facts of a finding from the graph with a query like this one:
```
MATCH (v:Vulnerability)<-[:ofVulnerability]-(f:Finding)-[:onAsset]->(a:Asset)
OPTIONAL MATCH (v)-[:hasWeakness]->(w:Weakness)
RETURN f.id, v, a, collect(w.id) AS cwe,
       [(m:RemediationMethod)-[:addresses]->(v) | m] AS methods
```
It then runs the rules and writes a `Decision` node, linked to each rule that fired and to the recommended controls and patch.

#figure(shot("neo4j.jpg", w: 88%), caption: [One finding in Neo4j Browser: the vulnerability, the server, the decision and the eight rules behind it.])

== Worked example
This is the proposal's worked example with a real CVE. *Input:* CVE-2023-0568 (CVSS 8.1, not in KEV) on `web-01` (network-facing, public IP, cloud).

#figure(caption: [Processing steps for the worked example])[#table(columns: (auto, auto, 1fr),
  [Rule], [Conclusion], [Reason],
  [S2], [rating = High], [CVSS 8.1],
  [E1], [exposure = High], [network-facing, public IP, no access limit],
  [T1], [impact = total], [confidentiality and integrity impact are both high],
  [X3], [automatable = no], [attack complexity is high, so X2 does not match],
  [R7], [priority = P2], [exposed, and the attack gives total control],
  [D2], [deadline = 14 days], [P2],
  [A1, A4], [patch; tighten security group], [a patch is in the library; the server is in the cloud])]

*Output:* P2 High, fix within 14 days, upgrade PHP to at least 8.2.3, and limit inbound access until then. The same CVE on the isolated server `lab-01` gives P4, at the next system upgrade.

#figure(shot("web.png", w: 78%), caption: [The case page for the worked example.])
#figure(shot("lab.png", w: 78%), caption: [The same vulnerability on the isolated lab server.])
#figure(shot("queue.png", w: 88%), caption: [The queue orders all 201 findings.])
#figure(shot("rules.png", w: 88%), caption: [The rule base. Switching a rule off decides every finding again: without E2, 33 findings change priority.])

= Evaluation

== Test design
The test set has #res.n cases. Each is a held-out CVE on one randomly chosen server that runs the affected product. No CVE appears twice, and none was used to write rules. The set covers all four priorities (#res.reference_mix.P1 P1, #res.reference_mix.P2 P2, #res.reference_mix.P3 P3 and #res.reference_mix.P4 P4) and includes #res.kev_cases known exploited CVEs.

*Reference.* The correct priority comes from the BOD 26-04 table, published by CERT/CC as an SSVC decision table. Its inputs are the KEV catalogue, the labels set by CISA's analysts, and whether the server is publicly exposed. We froze the rules, recorded their hash, and then ran the test.

*Comparison.* We compare VulnKB with three simpler versions: the CVSS rating alone, VulnKB with every server treated as public, and VulnKB with only the proposal's network-facing and IP facts.

== Results
#figure(image("img/agreement.png", width: 92%), caption: [Agreement with the reference on #res.n held-out cases.])

#let names = (vulnkb: "VulnKB", proposal_context: "VulnKB, proposal context", no_context: "VulnKB, no server context", cvss_only: "CVSS rating only")
#figure(caption: [Results on the held-out cases])[#table(columns: (1fr, auto, auto, auto, auto, auto, auto),
  [Method], [Agreement], [95% interval], [Kappa], [Macro F1], [Too late], [Too early],
  ..names.pairs().map(((k, n)) => { let s = res.against_bod.at(k); (n, pct(s.agreement), pct0(s.ci95.at(0)) + "–" + pct0(s.ci95.at(1)), n2(s.kappa), n2(s.macro_f1), str(s.too_late), str(s.too_early)) }).flatten())]

VulnKB agrees with the reference on *#vk.correct of #vk.n cases (#pct(vk.agreement))*, above the 80% target. The interval reaches down to #pct0(vk.ci95.at(0)), so a different sample could fall below the target. CVSS alone reaches #pct(base.agreement). The difference is significant (exact McNemar test, p < 0.001): VulnKB is right and CVSS wrong in #res.mcnemar_vs_cvss_only.only_first cases, and the reverse in #res.mcnemar_vs_cvss_only.only_second.

Removing the server context costs 35 points. This supports the project's main claim: context, more than the score, decides what to fix first.

#figure(caption: [Confusion matrix. Rows are the reference, columns are VulnKB.])[#table(columns: 5, align: center,
  [Reference], [P1], [P2], [P3], [P4],
  ..("P1", "P2", "P3", "P4").enumerate().map(((i, p)) => (p, ..vk.confusion.at(i).enumerate().map(((j, n)) => if i == j { strong(str(n)) } else { str(n) }))).flatten())]

Every miss is one level away. #vk.too_late cases were ranked too late, which is the more dangerous error, against #base.too_late for CVSS alone.

== Error analysis
#figure(caption: [All cases where VulnKB differs from the reference])[#table(columns: (1fr, auto, auto, auto),
  [Case], [Reference], [VulnKB], [Cause],
  ..cases.filter(c => c.reference != c.vulnkb).map(c => (c.case, c.reference, c.vulnkb, if c.wrong_facts == "" { "rule R10" } else { c.wrong_facts + " inferred wrongly" })).flatten())]

- *Inferred facts (8 cases).* VulnKB infers automatability and impact from the CVSS vector. Each inference matches CISA's analysts in #pct(res.derived_fact_accuracy.automatable) of cases. The vector is sometimes not enough; whether an attack can be scripted may depend on details found only in the advisory.
- *Rule R10 (2 cases).* We chose to raise severe flaws on business-critical internal servers from P4 to P3. BOD 26-04 does not consider criticality, so these count as misses, but they are intended.

== Other checks
- *Rule correctness.* Given CISA's own labels, the priority rules reproduce all 16 rows of the BOD 26-04 table. Every one of the #rb.rules.len() rules can fire.
- *Automated tests.* 14 tests cover rating boundaries, access paths, missing patches, conflict resolution and explanations. All pass.
- *Cases not in KEV.* KEV status is an input to both VulnKB and the reference, which helps agreement. On the #res.against_bod_non_kev.vulnkb.n cases outside KEV, agreement is #pct(res.against_bod_non_kev.vulnkb.agreement), against #pct(res.against_bod_non_kev.cvss_only.agreement) for CVSS alone.
- *Second reference.* Against the SSVC Deployer tree, VulnKB agrees on only #pct(res.against_deployer.vulnkb.agreement). The two expert frameworks themselves agree on just 24 of these 60 cases, because the Deployer tree weighs criticality and calls most cases "scheduled". VulnKB follows BOD 26-04, and its results should be read against that policy.

== Validation by people
// TODO (team): fill in after labelling. Run: python -m vulnkb.labelling score
*Not done yet.* The proposal planned for team members to label the cases separately and compare them with Cohen's kappa. The blank sheet is `evaluation/label_sheet.csv`. No security expert has reviewed the rules so far.

== Limitations
- *Simulated servers.* We wrote both the server facts and the statement of which servers are publicly exposed. Exposure was therefore always inferred correctly, and the added `publishedBy` and `accessLimit` facts were tested on the same 14 servers that inspired them. With the proposal's facts alone, agreement is #pct(res.against_bod.proposal_context.agreement). Real servers may fall between the two figures.
- *Shared source.* The priority rules come from the same directive as the reference. The test measures how well VulnKB applies that policy with incomplete facts, not whether the policy is right.
- *Sample.* KEV entries are over-represented (#res.kev_cases of #res.n), so the agreement rate does not describe a typical scanner report.
- *Versions.* A finding is created when a server runs the affected product; installed versions are not compared.
- *Library.* Entries are generated from NVD links and version ranges. They need a check against the vendor advisory before use.

== Possible improvements
- Use CISA's published labels when they exist, and infer them only when they do not.
- Import servers and findings from a real scanner and asset inventory.
- Compare installed versions with the affected ranges.
- Attach a confidence level to inferred facts, and ask the analyst when it is low.

= Conclusion
VulnKB turns a CVE and a server's context into a priority, a deadline and an explained set of actions. It combines an OWL ontology with #rb.rules.len() sourced rules in one Neo4j graph. On #res.n unseen vulnerabilities it agreed with CISA's current directive in #pct(vk.agreement) of cases, against #pct(base.agreement) for CVSS alone. The main open points are validation by people and a trial on real servers.

#heading(numbering: none)[References]
#set par(justify: false)
#bibliography("refs.yml", title: none, style: "ieee", full: true)

#heading(numbering: none)[Appendix A: Rule base]
#set text(9.5pt)
#table(columns: (auto, 1fr, auto, auto, auto),
  [Rule], [IF], [THEN], [Salience], [Source],
  ..rb.rules.map(r => (r.id, if r.at("if").len() == 0 { emph[otherwise] } else { r.at("if").join(" AND ") }, r.then, str(r.salience), r.source)).flatten())

#set text(11pt)
#heading(numbering: none)[Appendix B: Running the system]
Docker Desktop and Python 3.10 or later are needed. Run these in the project folder.
```
docker compose up -d
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m vulnkb.load               (build the knowledge base)
.venv\Scripts\python -m vulnkb.app                (http://127.0.0.1:5070)
.venv\Scripts\python -m unittest                  (tests)
.venv\Scripts\python -m vulnkb.evaluate heldout   (evaluation)
```
