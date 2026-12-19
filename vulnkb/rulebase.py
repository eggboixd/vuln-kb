"""Parse rules/rules.yaml into the plain dictionaries the engine uses."""
import re
from pathlib import Path
import yaml

PATH = Path(__file__).resolve().parent.parent / "rules" / "rules.yaml"
GIVEN = {"cvss", "AV", "AC", "PR", "UI", "C", "I", "A", "cwe", "inKEV", "networkFacing", "ipType",
         "hosting", "publishedBy", "accessLimit", "criticality", "patchAvailable", "workaroundAvailable"}
STAGES = ["rating", "exposure", "attack", "priority", "deadline", "action"]
COND = re.compile(r"^(\w+) (includes any of|>=|<=|!=|=|<|>|in) (.+)$")


def value(text):
    # yes/no stay words; YAML 1.1 would turn them into booleans
    return text if text in ("yes", "no") else yaml.safe_load(text)


def parse(path=PATH):
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    rules = []
    for r in doc["rules"]:
        conds = []
        for text in r["if"]:
            m = COND.match(text)
            if not m:
                raise ValueError(f"{r['id']}: cannot read condition '{text}'")
            conds.append({"attribute": m[1], "operator": m[2], "value": value(m[3])})
        attr, val = r["then"].split(" = ", 1)
        rules.append({"id": r["id"], "stage": r["stage"], "salience": r["salience"], "enabled": True,
                      "conditions": conds, "attribute": attr, "value": val,
                      "because": r["because"], "source": r["source"]})
    return {"rules": rules, "sources": doc["sources"], "controls": doc["controls"]}
