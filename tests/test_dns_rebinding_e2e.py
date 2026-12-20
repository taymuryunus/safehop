import socket
import unittest
from unittest.mock import AsyncMock, patch

from app.pinned_backend import PinnedIPBackend
from app.unshortener import resolve_redirect_chain


class DNSRebindingE2ETests(unittest.IsolatedAsyncioTestCase):

    async def test_rebinding_is_blocked_in_real_unshortener_flow(self):
        public_info = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 443),
            )
        ]

        private_info = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 443),
            )
        ]

        dns_answers = [public_info, private_info]

        def changing_dns(host, port, *args, **kwargs):
            if not dns_answers:
                raise AssertionError("Beklenmeyen ek DNS sorgusu")

            return dns_answers.pop(0)

        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock()
        fake_network.connect_unix_socket = AsyncMock()

        with patch(
            "socket.getaddrinfo",
            side_effect=changing_dns,
        ), patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ):
            final_url, hops, reason = await resolve_redirect_chain(
                "https://rebinding.example.test/"
            )

        self.assertEqual(
            final_url,
            "https://rebinding.example.test/",
        )
        self.assertEqual(hops, [])
        self.assertIn("ConnectError", reason)

        fake_network.connect_tcp.assert_not_awaited()
        self.assertEqual(dns_answers, [])


if __name__ == "__main__":
    unittest.main()
