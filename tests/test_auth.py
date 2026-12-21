import unittest
import secrets

from app import auth
from app.db import db


class AuthFlowTests(unittest.TestCase):
    def test_registration_verification_approval_and_session(self):
        email = "test-" + secrets.token_hex(6) + "@example.test"
        user = auth.register_user(email, "correct-horse-battery")
        self.assertEqual(user["status"], "pending")
        self.assertFalse(user["email_verified"])

        token = auth.issue_token(user["id"], "verify")
        self.assertEqual(auth.consume_token(token, "verify"), user["id"])
        verified = auth.get_user(user["id"])
        self.assertTrue(verified["email_verified"])

        approved = auth.update_user(user["id"], status="approved", plan="free", admin_id="test-admin")
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["plan"], "free")

        raw, csrf = auth.create_session(user["id"])
        session = auth.session_user(raw)
        self.assertEqual(session["id"], user["id"])
        self.assertTrue(session["csrf_token"])
        self.assertEqual(len(csrf), 43)

        auth.revoke_session(raw)
        self.assertIsNone(auth.session_user(raw))

    def test_password_reset_is_one_time(self):
        email = "reset-" + secrets.token_hex(6) + "@example.test"
        user = auth.register_user(email, "initial-password-123")
        token = auth.issue_token(user["id"], "reset")
        self.assertTrue(auth.reset_password(token, "new-password-456"))
        self.assertFalse(auth.reset_password(token, "another-password-789"))
        self.assertIsNotNone(auth.authenticate(email, "new-password-456"))
        self.assertIsNone(auth.authenticate(email, "initial-password-123"))

    def test_case_listing_is_scoped_to_owner(self):
        owner_a = "owner-" + secrets.token_hex(8)
        owner_b = "owner-" + secrets.token_hex(8)
        case = db.create_case("Aislamiento de prueba", owner_id=owner_a)
        try:
            ids_a = {item["id"] for item in db.list_cases(owner_id=owner_a, include_unowned=False)}
            ids_b = {item["id"] for item in db.list_cases(owner_id=owner_b, include_unowned=False)}
            self.assertIn(case["id"], ids_a)
            self.assertNotIn(case["id"], ids_b)
        finally:
            db.delete_case(case["id"])

    def test_rate_limit(self):
        bucket = "test:" + secrets.token_hex(8)
        self.assertTrue(auth.rate_limit_allow(bucket, maximum=2, window_seconds=60))
        self.assertTrue(auth.rate_limit_allow(bucket, maximum=2, window_seconds=60))
        self.assertFalse(auth.rate_limit_allow(bucket, maximum=2, window_seconds=60))


if __name__ == "__main__":
    unittest.main()
