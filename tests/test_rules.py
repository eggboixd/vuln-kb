"""Rule base and engine tests. They need no database: python -m unittest"""
import unittest
from vulnkb import engine, rulebase
from vulnkb.reference import BOD

RULES = rulebase.parse()["rules"]
BASE = {"cvss": 5.0, "AV": "N", "AC": "L", "PR": "L", "UI": "N", "C": "L", "I": "L", "A": "N", "cwe": [],
        "inKEV": False, "networkFacing": True, "ipType": "public", "hosting": "cloud", "publishedBy": "none", "accessLimit": "none",
        "criticality": "medium",
        "patchAvailable": True, "workaroundAvailable": False}


def run(**facts):
    return engine.infer(BASE | facts, RULES)


class RuleBase(unittest.TestCase):
    def test_static_checks_pass(self):
        self.assertEqual(engine.verify(RULES, rulebase.GIVEN), [])

    def test_static_checks_catch_mistakes(self):
        bad = dict(RULES[0], id="Z", salience=1, conditions=[{"attribute": "ghost", "operator": "=", "value": 1}])
        self.assertTrue(any("ghost" in p for p in engine.verify(RULES + [bad], rulebase.GIVEN)))

    def test_priority_rules_reproduce_every_row_of_bod_26_04(self):
        for (kev, exposed, auto, impact), expected in BOD.items():
            with self.subTest(kev=kev, exposed=exposed, auto=auto, impact=impact):
                got = run(inKEV=kev == "yes", networkFacing=exposed == "yes", automatable=auto, impact=impact)
                self.assertEqual(got["facts"]["priority"], expected)

    def test_every_rule_can_fire(self):
        import itertools
        seen = set()
        grid = itertools.product((3.0, 5.0, 8.0, 9.8), "NL", "NL", "HL", (True, False), (True, False),
                                 (("public", "none"), ("private", "none"), ("private", "load-balancer")), ("cloud", "on-prem"), ("medium", "high"),
                                 ((True, False), (False, True), (False, False)), ([], ["CWE-787"]))
        for cvss, av, pr, ci, kev, nf, (ip, via), host, crit, (patch, wa), cwe in grid:
            seen |= {f["rule"] for f in run(cvss=cvss, AV=av, PR=pr, C=ci, I=ci, inKEV=kev, networkFacing=nf, ipType=ip, publishedBy=via,
                     hosting=host, criticality=crit, patchAvailable=patch, workaroundAvailable=wa, cwe=cwe)["fired"]}
            if len(seen) == len(RULES):
                return
        self.assertEqual({r["id"] for r in RULES} - seen, set())


class Scenarios(unittest.TestCase):
    def test_same_cve_two_assets(self):
        """The opening example of the proposal."""
        cve = dict(cvss=9.8, PR="N", C="H", I="H")
        self.assertEqual(run(**cve)["facts"]["deadline"], "3 days")
        self.assertNotEqual(run(**cve, networkFacing=False, ipType="private", hosting="on-prem")["facts"]["priority"], "P1")

    def test_proposal_worked_example_is_p2(self):
        r = run(cvss=8.1, AC="H", PR="N", C="H", I="H")
        self.assertEqual((r["facts"]["rating"], r["facts"]["priority"]), ("High", "P2"))
        self.assertIn("apply-patch", r["facts"]["action"])

    def test_rating_boundaries(self):
        for cvss, rating in ((9.0, "Critical"), (8.9, "High"), (7.0, "High"), (6.9, "Medium"), (4.0, "Medium"), (3.9, "Low")):
            self.assertEqual(run(cvss=cvss)["facts"]["rating"], rating)

    def test_no_method_in_library(self):
        a = run(patchAvailable=False, inKEV=True, C="H", I="H")["facts"]["action"]
        self.assertTrue({"research-fix", "isolate-asset", "forensic-triage"} <= set(a))
        self.assertNotIn("apply-patch", a)

    def test_hosting_picks_the_control(self):
        hot = dict(PR="N")
        self.assertIn("tighten-security-group", run(**hot)["facts"]["action"])
        self.assertIn("tighten-firewall", run(**hot, hosting="on-prem")["facts"]["action"])


class Exposure(unittest.TestCase):
    def test_access_path(self):
        for nf, ip, via, limit, expected in (
                (True, "public", "none", "none", "High"), (True, "private", "reverse-proxy", "none", "High"),
                (True, "public", "none", "allow-list", "Medium"), (True, "private", "load-balancer", "vpn", "Medium"),
                (True, "private", "none", "none", "Medium"), (False, "private", "none", "none", "Low")):
            with self.subTest(ip=ip, via=via, limit=limit):
                self.assertEqual(run(networkFacing=nf, ipType=ip, publishedBy=via, accessLimit=limit)["facts"]["exposure"], expected)


class Engine(unittest.TestCase):
    def test_conflict_resolution_is_recorded(self):
        r = run()
        self.assertEqual(r["facts"]["exposure"], "High")
        self.assertIn(("E3", "E1"), {(o["rule"], o["by"]) for o in r["overridden"]})

    def test_explanation_contains_only_what_matters(self):
        ids = [f["rule"] for f in engine.support(run(PR="N", C="H", I="H"), "priority")]
        self.assertEqual(ids, ["E1", "X2", "T1", "R4"])      # no rating rule: it played no part

    def test_why_not_names_the_missing_fact(self):
        r = run(PR="N", C="H", I="H", networkFacing=False)
        r4 = next(w for w in engine.why_not(r, RULES, "priority", "P1") if w["rule"] == "R4")
        self.assertEqual([m["attribute"] for m in r4["missing"]], ["exposure"])

    def test_disabled_rule_does_not_fire(self):
        off = [dict(r, enabled=r["id"] != "R5") for r in RULES]
        facts = BASE | {"inKEV": True, "networkFacing": False}
        self.assertEqual(engine.infer(facts, off)["facts"]["priority"], "P4")


if __name__ == "__main__":
    unittest.main()
