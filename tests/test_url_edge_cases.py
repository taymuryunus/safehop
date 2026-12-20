import unittest
from unittest.mock import patch

from app.ssrf_guard import inspect_target_host


class URLEdgeCaseTests(unittest.TestCase):

    def test_rejects_invalid_ports(self):
        urls = [
            "https://example.com:99999",
            "https://example.com:abc",
            "https://example.com:0",
        ]

        for url in urls:
            with self.subTest(url=url):
                allowed, reason = inspect_target_host(url)
                self.assertFalse(allowed)
                self.assertEqual(reason, "INVALID_PORT")

    def test_rejects_invalid_ipv6_host(self):
        allowed, reason = inspect_target_host(
            "https://[invalid-ipv6]/"
        )

        self.assertFalse(allowed)
        self.assertEqual(reason, "INVALID_HOST")

    def test_rejects_url_credentials(self):
        allowed, reason = inspect_target_host(
            "https://user:password@example.com/"
        )

        self.assertFalse(allowed)
        self.assertEqual(
            reason,
            "URL_CREDENTIALS_NOT_ALLOWED",
        )

    def test_invalid_urls_do_not_trigger_dns(self):
        invalid_urls = [
            "https://example.com:99999",
            "https://example.com:abc",
            "https://example.com:0",
            "https://[invalid-ipv6]/",
            "https://user:password@example.com/",
        ]

        with patch(
            "app.ssrf_guard.socket.getaddrinfo"
        ) as dns_mock:
            for url in invalid_urls:
                with self.subTest(url=url):
                    allowed, reason = inspect_target_host(url)
                    self.assertFalse(allowed)
                    self.assertIsNotNone(reason)

            dns_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
