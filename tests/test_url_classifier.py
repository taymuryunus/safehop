import unittest

from app.url_classifier import classify_url


class URLClassifierTests(unittest.TestCase):
    def test_known_finance_domain(self):
        self.assertEqual(classify_url("https://paypal.com/login"), "finance")

    def test_known_finance_subdomain(self):
        self.assertEqual(classify_url("https://login.paypal.com"), "finance")

    def test_known_crypto_domain(self):
        self.assertEqual(classify_url("https://binance.com"), "crypto")

    def test_known_social_domain(self):
        self.assertEqual(classify_url("https://instagram.com"), "social")

    def test_known_shopping_domain(self):
        self.assertEqual(classify_url("https://amazon.com"), "shopping")

    def test_exact_cloud_subdomain(self):
        self.assertEqual(classify_url("https://drive.google.com"), "cloud")

    def test_unknown_github_pages_site(self):
        self.assertEqual(classify_url("https://example.github.io"), "unknown")

    def test_brand_inside_unrelated_domain_is_unknown(self):
        self.assertEqual(classify_url("https://paypal.com.evil.org"), "unknown")

    def test_unknown_domain(self):
        self.assertEqual(classify_url("https://unknown-example.net"), "unknown")

    def test_known_government_domain(self):
        self.assertEqual(classify_url("https://usa.gov"), "government")

    def test_invalid_url_is_unknown(self):
        self.assertEqual(classify_url("not a valid url"), "unknown")


if __name__ == "__main__":
    unittest.main()
