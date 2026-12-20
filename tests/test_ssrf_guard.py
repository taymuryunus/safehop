import unittest
from unittest.mock import patch

from app.ssrf_guard import inspect_target_host


class SSRFGuardTests(unittest.TestCase):
    def test_blocks_localhost_and_metadata_ip(self) -> None:
        ok_local, reason_local = inspect_target_host("http://localhost:8000/admin")
        self.assertFalse(ok_local)
        self.assertEqual(reason_local, "SSRF_LOCAL_HOST")

        ok_meta, reason_meta = inspect_target_host("[http://169.254.169.254/latest/meta-data/](http://169.254.169.254/latest/meta-data/)")
        self.assertFalse(ok_meta)
        self.assertEqual(reason_meta, "SSRF_PRIVATE_IP")

    def test_blocks_dns_resolving_to_private_ip(self) -> None:
        fake_info = [(2, 1, 6, "", ("10.0.0.5", 0))]
        with patch("app.ssrf_guard.socket.getaddrinfo", return_value=fake_info):
            ok, reason = inspect_target_host("[https://internal.example.test/hook](https://internal.example.test/hook)")
        self.assertFalse(ok)
        self.assertEqual(reason, "SSRF_RESOLVED_PRIVATE_IP")

    def test_allows_public_ip(self) -> None:
        fake_info = [(2, 1, 6, "", ("93.184.216.34", 0))]
        with patch("app.ssrf_guard.socket.getaddrinfo", return_value=fake_info):
            ok, reason = inspect_target_host("[https://example.com](https://example.com)")
        self.assertTrue(ok)
        self.assertIsNone(reason)


if __name__ == "__main__":
    unittest.main()
