import unittest

from lib.firewall_zones_fingerprint import fingerprint_owned_table
from lib.firewall_zones_ownership import OWNER_MARKER
from lib.firewall_zones_snapshot import (
    FirewallSnapshotError,
    validate_firewall_snapshot,
)
from lib.firewall_rollback_plan import (
    FirewallRollbackPlanError,
    build_firewall_rollback_plan,
)


def current_ruleset():
    return {"nftables": [
        {"table": {"family": "inet", "name": "router_control_zones"}},
        {"chain": {"family": "inet", "table": "router_control_zones",
                   "name": "zone_forward"}},
        {"rule": {"family": "inet", "table": "router_control_zones",
                  "chain": "zone_forward", "comment": OWNER_MARKER,
                  "expr": [
                      {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                 "right": ["established", "related"]}},
                      {"accept": None},
                  ]}},
        {"rule": {"family": "inet", "table": "router_control_zones",
                  "chain": "zone_forward", "expr": [{"drop": None}]}},
        {"table": {"family": "inet", "name": "filter", "comment": "foreign"}},
    ]}


def evidence(ruleset=None):
    live = fingerprint_owned_table(ruleset or current_ruleset())
    return {
        **{k: live[k] for k in ("schema", "family", "table", "sha256", "object_count")},
        "transaction_id": "tx-001",
        "snapshot_id": "snap-001",
        "boot_id": "00000000-0000-4000-8000-000000000001",
        "journal_schema": 2,
    }


def snapshot(prior_state="absent"):
    objects = []
    if prior_state == "owned":
        objects = [
            {"table": {"family": "inet", "name": "router_control_zones"}},
            {"chain": {"family": "inet", "table": "router_control_zones",
                       "name": "zone_forward"}},
            {"rule": {"family": "inet", "table": "router_control_zones",
                      "chain": "zone_forward", "comment": OWNER_MARKER,
                      "expr": [
                          {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                     "right": ["established", "related"]}},
                          {"accept": None},
                      ]}},
            {"rule": {"family": "inet", "table": "router_control_zones",
                      "chain": "zone_forward", "expr": [
                          {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                                     "right": "invalid"}},
                          {"drop": None},
                      ]}},
            {"rule": {"family": "inet", "table": "router_control_zones",
                      "chain": "zone_forward", "expr": [{"drop": None}]}},
        ]
    return {
        "schema": 1, "transaction_id": "tx-001", "captured_at": "",
        "family": "inet", "table": "router_control_zones",
        "prior_state": prior_state, "objects": objects,
    }


class FirewallRollbackPlanTests(unittest.TestCase):
    def test_public_snapshot_validator_accepts_valid_snapshot(self):
        self.assertIsNone(validate_firewall_snapshot(snapshot()))

    def test_public_snapshot_validator_rejects_unexpected_fields(self):
        invalid = snapshot()
        invalid["untrusted"] = True
        with self.assertRaises(FirewallSnapshotError):
            validate_firewall_snapshot(invalid)

    def test_snapshot_schema_rejects_boolean_instead_of_integer(self):
        invalid = snapshot()
        invalid["schema"] = True
        with self.assertRaises(FirewallSnapshotError):
            validate_firewall_snapshot(invalid)

    def test_absent_prior_state_produces_read_only_scoped_plan(self):
        plan = build_firewall_rollback_plan(
            snapshot(), current_ruleset(), evidence(),
            transaction_id="tx-001", snapshot_id="snap-001",
            boot_id="00000000-0000-4000-8000-000000000001",
        )
        self.assertEqual(plan["operation"], "remove_exact_owned_table")
        self.assertEqual(plan["table"], "router_control_zones")
        self.assertEqual(
            plan["nftables_batch"],
            "delete table inet router_control_zones\\n",
        )
        self.assertIsNone(plan["nftables_command"])
        self.assertFalse(plan["application_allowed"])
        self.assertFalse(plan["rollback_allowed"])
        self.assertFalse(plan["mutated"])

    def test_owned_prior_state_produces_scoped_atomic_restore_batch(self):
        plan = build_firewall_rollback_plan(
            snapshot("owned"), current_ruleset(), evidence(),
            transaction_id="tx-001", snapshot_id="snap-001",
            boot_id="00000000-0000-4000-8000-000000000001",
        )
        self.assertEqual(plan["operation"], "restore_exact_owned_table")
        self.assertIn("delete table inet router_control_zones", plan["nftables_batch"])
        self.assertIn("add table inet router_control_zones", plan["nftables_batch"])
        self.assertNotIn("flush ruleset", plan["nftables_batch"])
        self.assertNotIn("inet filter", plan["nftables_batch"])
        self.assertIsNone(plan["nftables_command"])
        self.assertFalse(plan["application_allowed"])
        self.assertFalse(plan["rollback_allowed"])
        self.assertFalse(plan["mutated"])

    def test_owned_prior_state_with_unsupported_expression_is_rejected(self):
        prior = snapshot("owned")
        prior["objects"][2]["rule"]["expr"] = [{"counter": None}, {"accept": None}]
        with self.assertRaises(FirewallRollbackPlanError):
            build_firewall_rollback_plan(
                prior, current_ruleset(), evidence(),
                transaction_id="tx-001", snapshot_id="snap-001",
                boot_id="00000000-0000-4000-8000-000000000001",
            )

    def test_foreign_table_is_not_touched_or_accepted(self):
        ruleset = current_ruleset()
        ruleset["nftables"][3]["rule"]["comment"] = "foreign"
        with self.assertRaises(FirewallRollbackPlanError):
            build_firewall_rollback_plan(
                snapshot(), ruleset, evidence(),
                transaction_id="tx-001", snapshot_id="snap-001",
                boot_id="00000000-0000-4000-8000-000000000001",
            )

    def test_live_table_change_invalidates_evidence(self):
        ruleset = current_ruleset()
        proof = evidence(ruleset)
        ruleset["nftables"][3]["rule"]["expr"] = [{"accept": None}]
        with self.assertRaises(FirewallRollbackPlanError):
            build_firewall_rollback_plan(
                snapshot(), ruleset, proof,
                transaction_id="tx-001", snapshot_id="snap-001",
                boot_id="00000000-0000-4000-8000-000000000001",
            )

    def test_transaction_snapshot_and_boot_bindings_are_required(self):
        with self.assertRaises(FirewallRollbackPlanError):
            build_firewall_rollback_plan(
                snapshot(), current_ruleset(), evidence(),
                transaction_id="tx-other", snapshot_id="snap-001",
                boot_id="00000000-0000-4000-8000-000000000001",
            )

    def test_foreign_table_changes_do_not_change_target_scope(self):
        ruleset = current_ruleset()
        proof = evidence(ruleset)
        ruleset["nftables"][-1]["table"]["comment"] = "changed by another manager"
        plan = build_firewall_rollback_plan(
            snapshot(), ruleset, proof,
            transaction_id="tx-001", snapshot_id="snap-001",
            boot_id="00000000-0000-4000-8000-000000000001",
        )
        self.assertEqual(plan["operation"], "remove_exact_owned_table")
        self.assertFalse(plan["mutated"])


if __name__ == "__main__":
    unittest.main()
