import os
import unittest
from unittest.mock import patch
import zap_security


class ZapSecurityTests(unittest.TestCase):
    @patch.dict(os.environ, {"ZAP_ALLOWED_TARGETS": "example.com"})
    @patch("zap_security.socket.getaddrinfo")
    def test_approved_public_target_is_normalized(self, resolver):
        resolver.return_value = [(None, None, None, None, ("93.184.216.34", 0))]
        result = zap_security.validate_target("https://EXAMPLE.com/account")
        self.assertEqual(result["host"], "example.com")
        self.assertEqual(result["url"], "https://example.com/account")

    @patch.dict(os.environ, {"ZAP_ALLOWED_TARGETS": "example.com"})
    def test_unapproved_host_is_rejected(self):
        with self.assertRaises(zap_security.TargetScopeError):
            zap_security.validate_target("https://not-example.com/")

    @patch.dict(os.environ, {"ZAP_ALLOWED_TARGETS": "example.com"})
    @patch("zap_security.socket.getaddrinfo")
    def test_private_resolution_is_rejected(self, resolver):
        resolver.return_value = [(None, None, None, None, ("127.0.0.1", 0))]
        with self.assertRaises(zap_security.TargetScopeError):
            zap_security.validate_target("https://example.com/")

    @patch.dict(os.environ, {"ZAP_API_URL": "http://zap:8080", "ZAP_API_KEY": "secret", "ZAP_OPERATOR_TOKEN": "operator-secret", "ZAP_ALLOWED_TARGETS": "example.com"})
    def test_status_does_not_expose_api_keys(self):
        result = zap_security.integration_status()
        self.assertTrue(result["configured"])
        self.assertNotIn("secret", str(result))

    @patch.dict(os.environ, {"ZAP_ALLOWED_TARGETS": "example.com"})
    def test_target_credentials_are_rejected(self):
        with self.assertRaises(zap_security.TargetScopeError):
            zap_security.validate_target("https://user:pass@example.com/")

    @patch.dict(os.environ, {"ZAP_OPERATOR_TOKEN": "operator-secret"})
    def test_operator_token_is_compared(self):
        self.assertTrue(zap_security.operator_token_valid("operator-secret"))
        self.assertFalse(zap_security.operator_token_valid("wrong"))
