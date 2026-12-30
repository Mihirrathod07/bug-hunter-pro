import unittest

from app.core.permissions import has_permission, permission_for_method


class Phase1BRbacTests(unittest.TestCase):
    def test_admin_has_all_permissions(self):
        self.assertTrue(has_permission("admin", "scope:write"))
        self.assertTrue(has_permission("admin", "reports:write"))

    def test_analyst_can_manage_scope_and_bounty(self):
        self.assertTrue(has_permission("analyst", "scope:write"))
        self.assertTrue(has_permission("analyst", "bounty:write"))

    def test_user_can_run_assessments_but_not_change_scope_policy(self):
        self.assertTrue(has_permission("user", "projects:write"))
        self.assertTrue(has_permission("user", "scans:write"))
        self.assertFalse(has_permission("user", "scope:write"))
        self.assertFalse(has_permission("user", "bounty:write"))

    def test_viewer_is_read_only(self):
        self.assertTrue(has_permission("viewer", "findings:read"))
        self.assertFalse(has_permission("viewer", "findings:write"))
        self.assertFalse(has_permission("viewer", "scans:write"))

    def test_unknown_or_empty_role_fails_closed(self):
        self.assertFalse(has_permission("owner", "projects:write"))
        self.assertFalse(has_permission(None, "projects:read"))

    def test_http_method_maps_to_read_or_write(self):
        for method in ("GET", "HEAD", "OPTIONS"):
            self.assertEqual(permission_for_method(method), "read")
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertEqual(permission_for_method(method), "write")


if __name__ == "__main__":
    unittest.main()
