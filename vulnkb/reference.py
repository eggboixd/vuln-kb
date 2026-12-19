"""Reference answers for the evaluation. Never imported by the system itself.

Main reference: CISA BOD 26-04 Table 1, published by CERT/CC as an SSVC decision table.
Second reference: the SSVC Deployer tree, which also weighs how critical the asset is.
Inputs are CISA analyst labels plus the asset's true exposure from data/assets.json.
"""
import csv, json
from .fetch import DATA

REF = DATA / "reference"
BOD_TO_P = {"fix on system upgrade": "P4", "60 days": "P3", "14 days": "P2", "3 days": "P1"}
SSVC_TO_P = {"immediate": "P1", "out-of-cycle": "P2", "scheduled": "P3", "defer": "P4"}


def _rows(name):
    with open(REF / name, newline="", encoding="utf-8") as f:
        return [list(r.values())[1:] for r in csv.DictReader(f)]


BOD = {tuple(r[:4]): BOD_TO_P[r[4].split(" &")[0]] for r in _rows("cisa_bod_26_04_1_0_0.csv")}
DEPLOYER = {tuple(r[:4]): SSVC_TO_P[r[4]] for r in _rows("ssvc_deployer_1_0_0.csv")}
LABELS = json.loads((REF / "labels.json").read_text(encoding="utf-8"))
ASSETS = {a["id"]: a for a in json.loads((DATA / "assets.json").read_text(encoding="utf-8"))}
yn = lambda b: "yes" if b else "no"


def bod(cve, in_kev, asset):
    s = LABELS[cve]
    return BOD[yn(in_kev), yn(ASSETS[asset]["publiclyExposed"]), s["automatable"], s["technicalImpact"]]


def deployer(cve, asset):
    s, a = LABELS[cve], ASSETS[asset]
    exposure = "open" if a["publiclyExposed"] else "controlled" if a["networkFacing"] else "small"
    exploitation = {"poc": "public poc"}.get(s["exploitation"], s["exploitation"])
    return DEPLOYER[exploitation, exposure, s["automatable"], a["criticality"]]
