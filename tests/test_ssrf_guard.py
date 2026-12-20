import unittest
from unittest.mock import patch

from app.ssrf_guard import inspect_target_host
from app.unshortener import resolve_redirect_chain


class SSRFGuardTests(unittest.TestCase):

    def test_blocks_localhost_and_metadata_ip(self):
        ok, reason = inspect_target_host("http://localhost:8000/admin")
        self.assertFalse(ok)
        self.assertEqual(reason, "SSRF_LOCAL_HOST")

        ok, reason = inspect_target_host(
            "http://169.254.169.254/latest/meta-data/"
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "SSRF_PRIVATE_IP")

    def test_blocks_dns_resolving_to_private_ip(self):
        fake_info = [(2, 1, 6, "", ("10.0.0.5", 0))]

        with patch(
            "app.ssrf_guard.socket.getaddrinfo",
            return_value=fake_info,
        ):
            ok, reason = inspect_target_host(
                "https://internal.example.test/hook"
            )

        self.assertFalse(ok)
        self.assertEqual(reason, "SSRF_RESOLVED_PRIVATE_IP")

    def test_allows_public_ip(self):
        fake_info = [(2, 1, 6, "", ("93.184.216.34", 0))]

        with patch(
            "app.ssrf_guard.socket.getaddrinfo",
            return_value=fake_info,
        ):
            ok, reason = inspect_target_host("https://example.com")

        self.assertTrue(ok)
        self.assertIsNone(reason)

    def test_blocks_request_before_http_client(self):
        with patch(
            "app.unshortener.inspect_target_host",
            return_value=(False, "SSRF_PRIVATE_IP"),
        ), patch("app.unshortener.httpx.AsyncClient") as client_mock:

            import asyncio
            final_url, hops, reason = asyncio.run(
                resolve_redirect_chain("http://127.0.0.1/admin")
            )

        client_mock.return_value.__aenter__.return_value.stream.assert_not_called()
        self.assertFalse(hops)
        self.assertIn("SSRF", reason)

    def test_blocks_private_redirect_before_second_request(self):
        import asyncio

        class FakeResponse:
            status_code = 302
            headers = {"location": "http://127.0.0.1/admin"}

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

        class FakeClient:
            def __init__(self, *args, **kwargs):
                self.calls = []

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            def stream(self, method, url):
                self.calls.append((method, url))
                return FakeResponse()

        fake_client = FakeClient()

        with patch(
            "app.unshortener.httpx.AsyncClient",
            return_value=fake_client,
        ), patch(
            "app.unshortener.inspect_target_host",
            side_effect=[
                (True, None),
                (False, "SSRF_PRIVATE_IP"),
            ],
        ):
            final_url, hops, reason = asyncio.run(
                resolve_redirect_chain("https://example.com")
            )

        self.assertEqual(len(fake_client.calls), 1)
        self.assertEqual(len(hops), 1)
        self.assertIn("SSRF", reason)

    def test_dns_failure_blocks_http_request(self):
        import asyncio

        with patch(
            "app.unshortener.inspect_target_host",
            return_value=(False, "DNS_RESOLUTION_FAILED"),
        ), patch("app.unshortener.httpx.AsyncClient") as client_mock:

            final_url, hops, reason = asyncio.run(
                resolve_redirect_chain("https://unresolvable.example")
            )

        client_mock.return_value.__aenter__.return_value.stream.assert_not_called()
        self.assertFalse(hops)
        self.assertIn("DNS_RESOLUTION_FAILED", reason)


if __name__ == "__main__":
    unittest.main()
