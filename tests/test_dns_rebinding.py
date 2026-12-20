import asyncio
import socket
import unittest
from unittest.mock import AsyncMock, patch

import httpcore

from app.pinned_backend import PinnedIPBackend
from app.ssrf_guard import inspect_target_host


class DNSRebindingTests(unittest.IsolatedAsyncioTestCase):

    async def test_public_dns_then_private_dns_is_blocked(self):
        public_info = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
             ("93.184.216.34", 443))
        ]

        private_info = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
             ("127.0.0.1", 443))
        ]

        dns_answers = [public_info, private_info]
        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock()

        def changing_dns(host, port, *args, **kwargs):
            if not dns_answers:
                raise AssertionError("Beklenmeyen üçüncü DNS sorgusu")
            return dns_answers.pop(0)

        with patch(
            "app.ssrf_guard.socket.getaddrinfo",
            side_effect=changing_dns,
        ):
            allowed, reason = inspect_target_host(
                "https://rebinding.example.test/"
            )

        self.assertTrue(allowed)
        self.assertIsNone(reason)

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            side_effect=changing_dns,
        ):
            backend = PinnedIPBackend()

            with self.assertRaises(httpcore.ConnectError):
                await backend.connect_tcp(
                    "rebinding.example.test",
                    443,
                    timeout=2,
                )

        fake_network.connect_tcp.assert_not_awaited()
        self.assertEqual(dns_answers, [])


if __name__ == "__main__":
    unittest.main()
