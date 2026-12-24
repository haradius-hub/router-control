import unittest

from lib.firewall_zones_ownership import (
    OWNER_MARKER, OwnershipInspectionError, inspect_ruleset_ownership,
)


def ruleset(*items):
    return {"nftables": list(items)}


def table():
    return {"table": {"family": "inet", "name": "router_control_zones", "handle": 1}}


def chain():
    return {"chain": {"family": "inet", "table": "router_control_zones",
                      "name": "zone_forward", "handle": 2}}


def baseline(comment=OWNER_MARKER, expr=None):
    if expr is None:
        expr = [
            {"match": {"left": {"ct": {"key": "state"}}, "op": "in",
                       "right": {"set": ["established", "related"]}}},
            {"accept": None},
        ]
    rule = {"family": "inet", "table": "router_control_zones",
            "chain": "zone_forward", "handle": 3, "expr": expr}
    if comment is not None:
        rule["comment"] = comment
    return {"rule": rule}


class FirewallZonesOwnershipTests(unittest.TestCase):
    def test_absent_table_is_only_safe_for_future_creation(self):
        result = inspect_ruleset_ownership({"nftables": []})
        self.assertEqual(result["status"], "absent")
        self.assertTrue(result["safe_to_create_later"])
        self.assertFalse(result["application_allowed"])
        self.assertFalse(result["mutated"])

    def test_exact_first_baseline_rule_identifies_owned_table(self):
        result = inspect_ruleset_ownership(ruleset(table(), chain(), baseline()))
        self.assertEqual(result["status"], "owned")
        self.assertTrue(result["owned"])
        self.assertFalse(result["application_allowed"])
        self.assertFalse(result["applied"])

    def test_table_comment_is_not_required(self):
        self.assertEqual(
            inspect_ruleset_ownership(ruleset(table(), chain(), baseline()))["status"],
            "owned",
        )

    def test_same_name_without_baseline_marker_is_unknown(self):
        result = inspect_ruleset_ownership(ruleset(table(), chain(), baseline(None)))
        self.assertEqual(result["status"], "unknown_unmarked")
        self.assertFalse(result["owned"])

    def test_foreign_rule_comment_is_not_owned(self):
        result = inspect_ruleset_ownership(ruleset(table(), chain(), baseline("managed elsewhere")))
        self.assertNotEqual(result["status"], "owned")

    def test_unknown_router_control_marker_version_is_rejected(self):
        result = inspect_ruleset_ownership(ruleset(
            table(), chain(), baseline("router-control;owner=router-control;schema=99")
        ))
        self.assertEqual(result["status"], "unknown_marker")
        self.assertFalse(result["owned"])

    def test_wrong_baseline_expression_is_not_owned(self):
        result = inspect_ruleset_ownership(ruleset(
            table(), chain(), baseline(expr=[{"drop": None}])
        ))
        self.assertNotEqual(result["status"], "owned")

    def test_marker_on_second_rule_is_rejected(self):
        second = baseline()
        second["rule"]["handle"] = 4
        first = baseline(None)
        result = inspect_ruleset_ownership(ruleset(table(), chain(), first, second))
        self.assertNotEqual(result["status"], "owned")

    def test_duplicate_target_table_is_rejected(self):
        with self.assertRaises(OwnershipInspectionError):
            inspect_ruleset_ownership(ruleset(table(), table(), chain(), baseline()))

    def test_duplicate_marker_is_rejected(self):
        second = baseline()
        second["rule"]["handle"] = 4
        with self.assertRaises(OwnershipInspectionError):
            inspect_ruleset_ownership(ruleset(table(), chain(), baseline(), second))

    def test_hooked_chain_is_not_owned(self):
        hooked = chain()
        hooked["chain"]["hook"] = "forward"
        self.assertNotEqual(
            inspect_ruleset_ownership(ruleset(table(), hooked, baseline()))["status"],
            "owned",
        )

    def test_other_tables_are_ignored(self):
        foreign = {"table": {"family": "inet", "name": "filter", "handle": 8}}
        result = inspect_ruleset_ownership(ruleset(
            {"metainfo": {"version": "1.0.6"}}, foreign,
            table(), chain(), baseline(),
        ))
        self.assertEqual(result["status"], "owned")

    def test_malformed_table_object_fails_closed(self):
        with self.assertRaises(OwnershipInspectionError):
            inspect_ruleset_ownership({"nftables": [{"table": "not-an-object"}]})

    def test_invalid_ruleset_shape_is_rejected(self):
        with self.assertRaises(OwnershipInspectionError):
            inspect_ruleset_ownership({"nftables": {}})


if __name__ == "__main__":
    unittest.main()
