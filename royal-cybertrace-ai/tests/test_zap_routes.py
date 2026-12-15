import os
import unittest
from unittest.mock import patch

import app


class ZapRouteAccessTests(unittest.TestCase):
    def setUp(self):
        self.client = app.app.test_client()

    @patch.dict(os.environ, {}, clear=True)
    def test_start_requires_operator_token(self):
        response = self.client.post("/api/security-testing/start", json={
            "url": "https://example.com/",
            "authorised": True,
            "authorisation_reference": "AUTH-123",
        })
        self.assertEqual(response.status_code, 401)

    @patch.dict(os.environ, {"ZAP_OPERATOR_TOKEN": "test-token"})
    def test_start_requires_authorisation_declaration(self):
        response = self.client.post(
            "/api/security-testing/start",
            headers={"X-CyberTrace-Operator-Token": "test-token"},
            json={"url": "https://example.com/"},
        )
        self.assertEqual(response.status_code, 403)

    @patch.dict(os.environ, {}, clear=True)
    def test_scan_status_requires_operator_token(self):
        response = self.client.post(
            "/api/security-testing/status",
            json={"scan_id": "1", "url": "https://example.com/"},
        )
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
