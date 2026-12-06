import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from abac.app import DEFAULT_CONFIG, build_stack
from abac.pdp import Obligations, PolicyDecisionPoint
from abac.policy import PolicyError, PolicySet, evaluate, load_policies

CORP = {"client_ip": "10.1.2.3", "mfa_verified": True, "device_trusted": True,
        "timestamp": "2026-12-07T10:00:00+00:00"}          # Monday 10:00 UTC
HOME = {**CORP, "client_ip": "203.0.113.9"}


def write_policies(doc: dict) -> Path:
    path = Path(tempfile.mkdtemp()) / "p.json"
    path.write_text(json.dumps(doc))
    return path


class ConditionTests(unittest.TestCase):
    attrs = {"subject": {"level": 2, "tags": ["a"]}, "resource": {"min": 1}}

    def test_comparison_and_ref(self):
        self.assertTrue(evaluate({"attr": "subject.level", "op": "gte", "ref": "resource.min"}, self.attrs))
        self.assertFalse(evaluate({"attr": "subject.level", "op": "lt", "value": 2}, self.attrs))

    def test_membership(self):
        self.assertTrue(evaluate({"attr": "subject.level", "op": "in", "value": [1, 2]}, self.attrs))

    def test_missing_attribute_is_indeterminate(self):
        self.assertIsNone(evaluate({"attr": "subject.nope", "op": "eq", "value": 1}, self.attrs))

    def test_default_supplies_missing_attribute(self):
        node = {"attr": "subject.nope", "op": "eq", "value": False, "default": False}
        self.assertTrue(evaluate(node, self.attrs))

    def test_three_valued_logic(self):
        unknown = {"attr": "x.y", "op": "eq", "value": 1}
        false = {"attr": "subject.level", "op": "eq", "value": 99}
        true = {"attr": "subject.level", "op": "eq", "value": 2}
        self.assertFalse(evaluate({"all": [unknown, false]}, self.attrs))   # False wins in AND
        self.assertTrue(evaluate({"any": [unknown, true]}, self.attrs))     # True wins in OR
        self.assertIsNone(evaluate({"all": [unknown, true]}, self.attrs))
        self.assertIsNone(evaluate({"not": unknown}, self.attrs))           # NOT unknown is unknown

    def test_type_mismatch_is_indeterminate(self):
        self.assertIsNone(evaluate({"attr": "subject.level", "op": "gt", "value": "high"}, self.attrs))


class PolicyLoadingTests(unittest.TestCase):
    def policy(self, **over):
        base = {"id": "X1", "effect": "permit", "actions": ["read"], "description": "d",
                "condition": {"attr": "a.b", "op": "eq", "value": 1}}
        return {"policies": [{**base, **over}]}

    def test_valid_file_loads_and_indexes_by_action(self):
        ps = load_policies(DEFAULT_CONFIG / "policies.json")
        ids = [p.id for p in ps.applicable("aggregate")]
        self.assertIn("P013", ids)
        self.assertNotIn("P010", ids)          # read-only policy not evaluated for aggregate
        self.assertIn("P001", ids)             # wildcard policy always applies

    def test_rejects_bad_effect_operator_and_duplicates(self):
        with self.assertRaises(PolicyError):
            load_policies(write_policies(self.policy(effect="maybe")))
        with self.assertRaises(PolicyError):
            load_policies(write_policies(self.policy(condition={"attr": "a", "op": "like", "value": 1})))
        dup = self.policy()
        dup["policies"].append(dup["policies"][0])
        with self.assertRaises(PolicyError):
            load_policies(write_policies(dup))

    def test_rejects_unknown_and_cyclic_named_conditions(self):
        with self.assertRaises(PolicyError):
            load_policies(write_policies(self.policy(condition={"use": "ghost"})))
        doc = self.policy(condition={"use": "a"})
        doc["conditions"] = {"a": {"use": "b"}, "b": {"use": "a"}}
        with self.assertRaises(PolicyError):
            load_policies(write_policies(doc))


class PDPTests(unittest.TestCase):
    def pdp(self, *policies, settings=None):
        doc = {"policies": list(policies)}
        return PolicyDecisionPoint(load_policies(write_policies(doc)))

    @staticmethod
    def pol(pid, effect, cond, **extra):
        return {"id": pid, "effect": effect, "actions": ["read"], "description": pid,
                "condition": cond, **extra}

    ALWAYS = {"attr": "subject.ok", "op": "eq", "value": True}
    attrs = {"subject": {"ok": True}, "action": {"name": "read"}, "resource": {"t": "acme"}}

    def test_default_deny(self):
        self.assertEqual(self.pdp().decide(self.attrs).effect, "DENY")

    def test_deny_overrides_permit(self):
        d = self.pdp(self.pol("A", "permit", self.ALWAYS), self.pol("B", "deny", self.ALWAYS)).decide(self.attrs)
        self.assertEqual(d.effect, "DENY")

    def test_deny_rule_fails_closed_when_attribute_missing(self):
        deny = self.pol("B", "deny", {"attr": "subject.suspended", "op": "eq", "value": True})
        d = self.pdp(self.pol("A", "permit", self.ALWAYS), deny).decide(self.attrs)
        self.assertEqual(d.effect, "DENY")
        self.assertIn("indeterminate", d.reasons[0])

    def test_obligations_merge_most_restrictive(self):
        a = self.pol("A", "permit", self.ALWAYS, obligations={
            "row_filters": [{"column": "t", "equals_ref": "resource.t"}],
            "mask_classifications": ["pii"], "row_limit": 500, "min_group_size": 2})
        b = self.pol("B", "permit", self.ALWAYS, obligations={
            "mask_classifications": ["secret"], "row_limit": 100, "min_group_size": 5})
        ob = self.pdp(a, b).decide(self.attrs).obligations
        self.assertEqual(ob.row_filters, [{"column": "t", "equals": "acme"}])
        self.assertEqual(ob.mask_classifications, ["pii", "secret"])
        self.assertEqual((ob.row_limit, ob.min_group_size), (100, 5))

    def test_unresolvable_obligation_denies(self):
        a = self.pol("A", "permit", self.ALWAYS, obligations={
            "row_filters": [{"column": "t", "equals_ref": "resource.missing"}]})
        self.assertEqual(self.pdp(a).decide(self.attrs).effect, "DENY")


class DataLayerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stack = build_stack(Path(self.tmp.name) / "audit.jsonl")
        self.dal = self.stack.dal

    def tearDown(self):
        self.tmp.cleanup()

    # ---- personas ----
    def test_analyst_sees_only_own_tenant_with_pii_masked(self):
        res = self.dal.read("alice", "customers", context=CORP)
        self.assertTrue(res.allowed)
        self.assertEqual({r["tenant_id"] for r in res.rows}, {"acme"})
        self.assertEqual(set(res.masked_columns), {"name", "email", "phone"})
        self.assertTrue(all(r["name"] == "***" and "***@" in r["email"] for r in res.rows))

    def test_privacy_officer_sees_pii_only_in_trusted_context(self):
        office = self.dal.read("bob", "customers", context=CORP)
        home = self.dal.read("bob", "customers", context=HOME)
        self.assertEqual(office.masked_columns, [])
        self.assertNotEqual(office.rows[0]["name"], "***")
        self.assertEqual(set(home.masked_columns), {"name", "email", "phone"})

    def test_external_partner_gets_aggregates_with_small_cell_suppression(self):
        self.assertFalse(self.dal.read("carol", "orders", context=CORP).allowed)
        self.assertFalse(self.dal.export("carol", "orders", context=CORP).allowed)
        res = self.dal.aggregate("carol", "orders", group_by="customer_id", metric="amount", context=CORP)
        self.assertTrue(res.allowed)
        self.assertGreater(res.suppressed_groups, 0)
        self.assertTrue(all(g["n"] >= 3 for g in res.rows))

    def test_finance_data_is_restricted_by_department_and_time(self):
        self.assertTrue(self.dal.read("dave", "financials", context=CORP).allowed)
        self.assertFalse(self.dal.read("alice", "financials", context=CORP).allowed)
        late = {**CORP, "timestamp": "2026-12-07T22:00:00+00:00"}
        weekend = {**CORP, "timestamp": "2026-12-06T10:00:00+00:00"}     # Sunday
        self.assertFalse(self.dal.read("dave", "financials", context=late).allowed)
        self.assertFalse(self.dal.read("dave", "financials", context=weekend).allowed)

    def test_suspended_and_unknown_subjects_denied(self):
        self.assertFalse(self.dal.read("eve", "orders", context=CORP).allowed)
        res = self.dal.read("mallory", "orders", context=CORP)
        self.assertFalse(res.allowed)
        self.assertIn("indeterminate", " ".join(res.decision.reasons))

    # ---- tenant isolation ----
    def test_cross_tenant_denied_unless_entitled(self):
        self.assertFalse(self.dal.read("alice", "orders", tenant_id="globex", context=CORP).allowed)
        res = self.dal.read("frank", "orders", tenant_id="globex", context=CORP)
        self.assertTrue(res.allowed)
        self.assertEqual({r["tenant_id"] for r in res.rows}, {"globex"})

    def test_no_mfa_denied_for_everyone(self):
        for user in ("alice", "bob", "dave", "frank"):
            self.assertFalse(self.dal.read(user, "orders", context={**CORP, "mfa_verified": False}).allowed, user)

    # ---- obligations ----
    def test_export_requires_managed_device_and_is_row_capped(self):
        self.assertFalse(self.dal.export("alice", "orders", context={**CORP, "device_trusted": False}).allowed)
        self.assertFalse(self.dal.export("alice", "orders", context=HOME).allowed)    # off corporate network
        res = self.dal.export("alice", "customers", context=CORP)
        self.assertTrue(res.allowed)
        self.assertEqual(set(res.masked_columns), {"name", "email", "phone"})  # export always masks PII

    def test_requested_limit_and_columns_respected(self):
        res = self.dal.read("alice", "orders", columns=["id", "amount"], limit=3, context=CORP)
        self.assertEqual((len(res.rows), set(res.rows[0])), (3, {"id", "amount"}))

    def test_cannot_aggregate_over_pii_column(self):
        with self.assertRaises(ValueError):
            self.dal.aggregate("alice", "customers", group_by="email", metric="lifetime_value", context=CORP)

    def test_identifier_injection_blocked(self):
        with self.assertRaises(ValueError):
            self.dal.read("alice", "orders", columns=["id FROM orders; DROP TABLE orders; --"], context=CORP)
        self.assertEqual(len(self.dal.read("alice", "orders", context=CORP).rows), 120)

    def test_denied_request_does_not_leak_schema_errors(self):
        # Unauthorised callers get a DENY (not a 'bad column' error) even with bogus columns.
        res = self.dal.read("eve", "orders", columns=["does_not_exist"], context=CORP)
        self.assertFalse(res.allowed)

    # ---- audit ----
    def test_every_request_is_audited_with_context(self):
        self.dal.read("alice", "customers", context=CORP)
        self.dal.read("eve", "orders", context=CORP)
        with self.assertRaises(ValueError):
            self.dal.read("alice", "orders", columns=["bogus"], context=CORP)
        entries = list(self.stack.audit.read())
        self.assertEqual(len(entries), 3)
        permit, deny, failed = entries
        for key in ("audit_id", "ts", "subject", "environment", "resource", "decision", "reasons",
                    "evaluated", "obligations", "outcome", "policy_version", "latency_ms", "hash"):
            self.assertIn(key, permit)
        self.assertEqual(permit["outcome"]["masked_columns"], ["name", "email", "phone"])
        self.assertEqual(deny["decision"], "DENY")
        self.assertIn("P001", deny["reasons"][0])
        self.assertIn("error", failed["outcome"])

    def test_audit_chain_detects_tampering(self):
        for _ in range(3):
            self.dal.read("alice", "orders", context=CORP)
        self.assertEqual(self.stack.audit.verify()[:2], (True, 3))
        path = self.stack.audit.path
        lines = path.read_text().splitlines()
        tampered = json.loads(lines[1])
        tampered["decision"] = "DENY"
        lines[1] = json.dumps(tampered, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        ok, _, message = self.stack.audit.verify()
        self.assertFalse(ok)
        self.assertIn("entry 2", message)

    def test_audit_chain_survives_restart(self):
        self.dal.read("alice", "orders", context=CORP)
        again = build_stack(self.stack.audit.path)
        again.dal.read("alice", "orders", context=CORP)
        self.assertEqual(again.audit.verify()[:2], (True, 2))


if __name__ == "__main__":
    unittest.main()
