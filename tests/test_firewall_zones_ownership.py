import unittest

from lib.firewall_zones_ownership import (
    OWNER_MARKER,
    OwnershipInspectionError,
    inspect_ruleset_ownership,
)


def ruleset(*tables):
    return {"nftables": [{"table": item} for item in tables]}


def target(comment_marker="missing"):
    item = {"family": "inet", "name": "router_control_zones"}
    if comment_marker != "missing":
        item["comment"] = comment_marker
    return item


class FirewallZonesOwnershipTests(unittest.TestCase):
    def test_absent_table_is_only_safe_for_future_creation(self):
        result = inspect_ruleset_ownership({"nftables": []})
        self.assertEqual(result["status"], "absent")
        self.assertTrue(result["safe_to_create_later"])
        self.assertFalse(result["application_allowed"])
        self.assertFalse(result["mutated"])

    def test_exact_marker_identifies_owned_table_but_does_not_allow_application(self):
        result = inspect_ruleset_ownership(ruleset(target(OWNER_MARKER)))
        self.assertEqual(result["status"], "owned")
        self.assertTrue(result["owned"])
        self.assertFalse(result["application_allowed"])
        self.assertFalse(result["applied"])

    def test_same_name_without_marker_is_unknown_not_owned(self):
        result = inspect_ruleset_ownership(ruleset(target()))
        self.assertEqual(result["status"], "unknown_unmarked")
        self.assertFalse(result["owned"])
        self.assertFalse(result["safe_to_create_later"])

    def test_foreign_comment_is_foreign(self):
        result = inspect_ruleset_ownership(ruleset(target("managed by another tool")))
        self.assertEqual(result["status"], "foreign")
        self.assertFalse(result["owned"])

    def test_unknown_router_control_marker_version_is_rejected(self):
        result = inspect_ruleset_ownership(
            ruleset(target("router-control;owner=router-control;schema=99"))
        )
        self.assertEqual(result["status"], "unknown_marker")
        self.assertFalse(result["owned"])

    def test_non_text_marker_is_invalid(self):
        result = inspect_ruleset_ownership(ruleset(target(42)))
        self.assertEqual(result["status"], "invalid_marker")
        self.assertFalse(result["owned"])

    def test_duplicate_target_table_is_rejected(self):
        with self.assertRaises(OwnershipInspectionError):
            inspect_ruleset_ownership(ruleset(target(), target(OWNER_MARKER)))

    def test_invalid_ruleset_shape_is_rejected(self):
        with self.assertRaises(OwnershipInspectionError):
            inspect_ruleset_ownership({"nftables": {}})


if __name__ == "__main__":
    unittest.main()
