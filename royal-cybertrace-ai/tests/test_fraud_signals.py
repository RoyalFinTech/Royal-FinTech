import unittest
from fraud_signals import assess_brand_lookalike

class BrandLookalikeTests(unittest.TestCase):
    def test_brand_plus_extra_text_is_flagged(self):
        result = assess_brand_lookalike("PayPal", "paypal-support.example")
        self.assertIn("brand_in_domain_label", {x["code"] for x in result["signals"]})

    def test_brand_in_subdomain_is_flagged(self):
        result = assess_brand_lookalike("PayPal", "paypal.login.example")
        self.assertIn("brand_in_subdomain", {x["code"] for x in result["signals"]})

    def test_neutral_domain_does_not_claim_safety(self):
        result = assess_brand_lookalike("PayPal", "unrelated.example")
        self.assertEqual(result["assessment"], "REVIEW REQUIRED")
        self.assertIn("no_string_signal", {x["code"] for x in result["signals"]})

    def test_invalid_domain_rejected(self):
        with self.assertRaises(ValueError):
            assess_brand_lookalike("PayPal", "localhost")

if __name__ == "__main__":
    unittest.main()
