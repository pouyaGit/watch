"""Renaming display labels must preserve scan-tool role authorization."""
import sys
import unittest

sys.path.insert(0, "/opt/watch/mcp")
import mcp_policy
from bughunt.openbot import role_for_name


class DisplayNameRoleTests(unittest.TestCase):
    def test_all_twelve_labels_keep_their_internal_roles(self):
        names = ["Coordinator", "Target Prioritizer", "IDOR Hunter", "SSRF Hunter",
                 "XSS Hunter", "Mass Assignment Hunter", "Injection Hunter",
                 "Auth & Sessions", "Business Logic Hunter", "File Upload Hunter",
                 "Security Research", "Validator"]
        for name in names:
            self.assertEqual(mcp_policy.role_name(name), role_for_name(name), name)

    def test_old_labels_remain_compatible(self):
        self.assertEqual(mcp_policy.role_name("WATCH_XSS — XSS & Client-Side"), "WATCH_XSS")

    def test_unassigned_roles_gain_no_scan_permission(self):
        for name in ["Coordinator", "Target Prioritizer", "Auth & Sessions", "Security Research", "SSRF Hunter"]:
            role = mcp_policy.role_name(name)
            self.assertNotIn(role, mcp_policy.ZAP_ASSIGNED)
            self.assertNotIn(role, mcp_policy.DALFOX_ASSIGNED)

    def test_unknown_label_is_not_a_known_scan_role(self):
        self.assertNotIn(mcp_policy.role_name("arbitrary user"), mcp_policy.ZAP_ASSIGNED)


if __name__ == "__main__":
    unittest.main()
