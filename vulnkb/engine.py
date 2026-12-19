"""Forward-chaining inference engine with an explanation facility.

The engine knows nothing about security. Rules are data:
    {"id", "stage", "salience", "enabled", "conditions": [{attribute, operator, value}],
     "attribute", "value", "because", "source"}

Cycle: match every unfired rule against working memory, pick one (conflict
resolution: highest salience, then most conditions, then rule order), assert its
conclusion, repeat until nothing matches. An attribute holds one value, set by the
first rule that fires; later rules for it are recorded as overridden. Attributes
in MULTI collect several values instead.
"""
import operator

MULTI = {"action"}


def _as_list(v):
    return v if isinstance(v, list) else [v]


OPS = {
    "=": operator.eq, "!=": operator.ne,
    ">=": operator.ge, "<=": operator.le, ">": operator.gt, "<": operator.lt,
    "in": lambda a, b: a in b,
    "includes any of": lambda a, b: bool(set(_as_list(a)) & set(b)),
}


def holds(cond, wm):
    """A condition on an unknown fact is false (closed world)."""
    a = wm.get(cond["attribute"])
    return a is not None and OPS[cond["operator"]](a, cond["value"])


def infer(facts, rules):
    wm = dict(facts)
    origin, fired, overridden = {}, [], []
    waiting = [r for r in rules if r.get("enabled", True)]
    while True:
        agenda = [r for r in waiting if all(holds(c, wm) for c in r["conditions"])]
        if not agenda:
            break
        rule = max(agenda, key=lambda r: (r["salience"], len(r["conditions"]), -rules.index(r)))
        waiting.remove(rule)
        attr, val = rule["attribute"], rule["value"]
        if attr in MULTI:
            wm.setdefault(attr, [])
            if val not in wm[attr]:
                wm[attr] = wm[attr] + [val]
        elif attr in wm:
            overridden.append({"rule": rule["id"], "attribute": attr, "value": val,
                               "by": origin.get(attr, "given fact")})
            continue
        else:
            wm[attr] = val
            origin[attr] = rule["id"]
        fired.append({
            "order": len(fired) + 1, "rule": rule["id"], "stage": rule["stage"],
            "attribute": attr, "value": val, "because": rule["because"], "source": rule["source"],
            "premises": [{**c, "actual": wm[c["attribute"]], "from": origin.get(c["attribute"])}
                         for c in rule["conditions"]],
        })
    return {"facts": wm, "fired": fired, "overridden": overridden}


def support(result, attribute):
    """Backward walk over the trace: only the rules the conclusion depends on."""
    by_rule = {f["rule"]: f for f in result["fired"]}
    need = [f["rule"] for f in result["fired"] if f["attribute"] == attribute]
    seen = set()
    while need:
        r = need.pop()
        if r not in seen:
            seen.add(r)
            need += [p["from"] for p in by_rule[r]["premises"] if p["from"]]
    return [f for f in result["fired"] if f["rule"] in seen]


def why_not(result, rules, attribute, value):
    """For each rule that could have concluded attribute=value: what was missing?"""
    wm = result["facts"]
    out = []
    for r in rules:
        if r.get("enabled", True) and (r["attribute"], r["value"]) == (attribute, value):
            missing = [{**c, "actual": wm.get(c["attribute"])} for c in r["conditions"] if not holds(c, wm)]
            out.append({"rule": r["id"], "missing": missing})
    return out


def verify(rules, given):
    """Static checks on a rule base. Returns a list of problems (empty = consistent)."""
    problems, ids = [], set()
    makers = {}
    for r in rules:
        if r["id"] in ids:
            problems.append(f"duplicate id {r['id']}")
        ids.add(r["id"])
        makers.setdefault(r["attribute"], []).append(r)
        if not r["source"]:
            problems.append(f"{r['id']}: no source cited")
    signature = {}
    for r in rules:
        for c in r["conditions"]:
            a = c["attribute"]
            if c["operator"] not in OPS:
                problems.append(f"{r['id']}: unknown operator {c['operator']}")
            if a not in given and a not in makers:
                problems.append(f"{r['id']}: '{a}' is neither a given fact nor derived")
            for m in makers.get(a, []):
                if m["salience"] <= r["salience"]:
                    problems.append(f"{r['id']} may fire before {m['id']} sets '{a}'")
        sig = (r["attribute"], str(sorted((c["attribute"], c["operator"], str(c["value"])) for c in r["conditions"])))
        if r["attribute"] not in MULTI and sig in signature:
            problems.append(f"{r['id']} has the same conditions as {signature[sig]}")
        signature[sig] = r["id"]
    return problems
