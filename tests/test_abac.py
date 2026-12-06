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
        self.assertIsNone(evaluate({"all": [
            {"attr": "subject.nope", "op": "eq", "value": 1},
            {"attr": "subject.level", "op": "gte", "value": 1}
        ]}, self.attrs))
        self.assertFalse(evaluate({"all": [
            {"attr": "subject.nope", "op": "eq", "value": 1},
            {"attr": "subject.level", "op": "lt", "value": 1}
        ]}, self.attrs))
        self.assertTrue(evaluate({"any": [
            {"attr": "subject.nope", "op": "eq", "value": 1},
            {"attr": "subject.level", "op": "gte", "value": 1}
        ]}, self.attrs))
        self.assertIsNone(evaluate({"not": {"attr": "subject.nope", "op": "eq", "value": 1}}, self.attrs))

    def test_unknown_operator_is_indeterminate(self):
        self.assertIsNone(evaluate({"attr": "subject.level", "op": "unknown", "value": 2}, self.attrs))


class PolicyTests(unittest.TestCase):
    def test_duplicate_priority_rejected(self):
        doc = {"version": 1, "policies": [
            {"id": "a", "priority": 1, "effect": "allow", "actions": ["read"], "condition": {"const": True}},
            {"id": "b", "priority": 1, "effect": "deny", "actions": ["read"], "condition": {"const": True}}
        ]}
        with self.assertRaises(PolicyError):
            load_policies(write_policies(doc))

    def test_malformed_effect_rejected(self):
        doc = {"version": 1, "policies": [
            {"id": "bad", "priority": 1, "effect": "permit", "actions": ["read"], "condition": {"const": True}}
        ]}
        with self.assertRaises(PolicyError):
            load_policies(write_policies(doc))

    def test_deny_overrides(self):
        doc = {"version": 1, "policies": [
            {"id": "allow", "priority": 20, "effect": "allow", "actions": ["read"], "condition": {"const": True}},
            {"id": "deny", "priority": 10, "effect": "deny", "actions": ["read"], "condition": {"const": True}}
        ]}
        ps = load_policies(write_policies(doc))
        decision = PolicyDecisionPoint(ps).decide("read", {"subject": {}, "resource": {}, "environment": {}})
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.policy_id, "deny")

    def test_no_matching_policy_denies(self):
        ps = PolicySet(version=1, policies=())
        decision = PolicyDecisionPoint(ps).decide("read", {"subject": {}, "resource": {}, "environment": {}})
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "default_deny")


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stack = build_stack(
            config_dir=DEFAULT_CONFIG,
            database_path=Path(self.tmp.name) / "data.db",
            audit_path=Path(self.tmp.name) / "audit.jsonl",
        )

    def request(self, user, resource, action="read", env=None, **kwargs):
        return self.stack.data_layer.access(user, resource, action, env or CORP, **kwargs)

    def test_analyst_can_read_own_tenant(self):
        result = self.request("alice", "orders")
        self.assertTrue(result.allowed)
        self.assertGreater(len(result.rows), 0)
        self.assertTrue(all(row["tenant_id"] == "tenant_a" for row in result.rows))

    def test_analyst_cannot_read_other_tenant(self):
        result = self.request("alice", "orders", requested_tenant="tenant_b")
        self.assertFalse(result.allowed)

    def test_manager_can_read_own_tenant(self):
        result = self.request("bob", "orders")
        self.assertTrue(result.allowed)

    def test_admin_can_read_across_tenants(self):
        result = self.request("carol", "orders", requested_tenant="tenant_b")
        self.assertTrue(result.allowed)
        self.assertTrue(all(row["tenant_id"] == "tenant_b" for row in result.rows))

    def test_analyst_denied_sensitive_columns(self):
        result = self.request("alice", "customers")
        self.assertTrue(result.allowed)
        self.assertTrue(result.rows)
        self.assertNotIn("email", result.rows[0])

    def test_manager_can_read_sensitive_columns(self):
        result = self.request("bob", "customers")
        self.assertTrue(result.allowed)
        self.assertIn("email", result.rows[0])

    def test_untrusted_device_denied(self):
        env = {**CORP, "device_trusted": False}
        result = self.request("alice", "orders", env=env)
        self.assertFalse(result.allowed)

    def test_no_mfa_denied(self):
        env = {**CORP, "mfa_verified": False}
        result = self.request("alice", "orders", env=env)
        self.assertFalse(result.allowed)

    def test_home_ip_denied(self):
        result = self.request("alice", "orders", env=HOME)
        self.assertFalse(result.allowed)

    def test_unknown_user_denied(self):
        result = self.request("unknown", "orders")
        self.assertFalse(result.allowed)

    def test_unknown_resource_denied(self):
        result = self.request("alice", "unknown")
        self.assertFalse(result.allowed)

    def test_write_denied(self):
        result = self.request("alice", "orders", action="write")
        self.assertFalse(result.allowed)

    def test_row_filter_is_enforced(self):
        result = self.request("alice", "orders")
        self.assertTrue(result.allowed)
        self.assertTrue(all(row["tenant_id"] == "tenant_a" for row in result.rows))

    def test_column_filter_is_enforced(self):
        result = self.request("alice", "customers")
        self.assertTrue(result.allowed)
        self.assertNotIn("email", result.rows[0])

    def test_sql_injection_attempt_does_not_escape_tenant(self):
        result = self.request("alice", "orders", requested_tenant="tenant_a' OR 1=1 --")
        self.assertFalse(result.allowed)

    def test_audit_records_allow_and_deny(self):
        self.request("alice", "orders")
        self.request("alice", "orders", requested_tenant="tenant_b")
        records = self.stack.audit_log.read_all()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["decision"], "allow")
        self.assertEqual(records[1]["decision"], "deny")

    def test_audit_integrity_chain(self):
        self.request("alice", "orders")
        self.request("alice", "orders", requested_tenant="tenant_b")
        self.assertTrue(self.stack.audit_log.verify_integrity())
        path = Path(self.tmp.name) / "audit.jsonl"
        lines = path.read_text().splitlines()
        record = json.loads(lines[0])
        record["decision"] = "deny"
        lines[0] = json.dumps(record)
        path.write_text("\n".join(lines) + "\n")
        self.assertFalse(self.stack.audit_log.verify_integrity())


if __name__ == "__main__":
    unittest.main()
