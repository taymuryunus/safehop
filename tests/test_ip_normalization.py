import socket
import unittest
from unittest.mock import AsyncMock, patch

import httpcore

from app.pinned_backend import PinnedIPBackend
from app.ssrf_guard import inspect_target_host


class IPNormalizationTests(unittest.IsolatedAsyncioTestCase):

    def test_blocks_mapped_loopback_literal(self):
        allowed, reason = inspect_target_host(
            "http://[::ffff:127.0.0.1]/"
        )
        self.assertFalse(allowed)
        self.assertEqual(reason, "SSRF_PRIVATE_IP")

    def test_blocks_mapped_private_dns_address(self):
        fake_info = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("::ffff:10.0.0.1", 443, 0, 0),
            )
        ]

        with patch(
            "app.ssrf_guard.socket.getaddrinfo",
            return_value=fake_info,
        ):
            allowed, reason = inspect_target_host(
                "https://mapped.example.test/"
            )

        self.assertFalse(allowed)
        self.assertEqual(reason, "SSRF_RESOLVED_PRIVATE_IP")

    async def test_backend_blocks_mapped_private_dns_address(self):
        fake_info = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("::ffff:169.254.169.254", 443, 0, 0),
            )
        ]

        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock()

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=fake_info,
        ):
            backend = PinnedIPBackend()

            with self.assertRaises(httpcore.ConnectError):
                await backend.connect_tcp(
                    "mapped.example.test", 443
                )

        fake_network.connect_tcp.assert_not_awaited()

    async def test_backend_accepts_public_mapped_address(self):
        fake_info = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("::ffff:8.8.8.8", 443, 0, 0),
            )
        ]

        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock(
            return_value="CONNECTED"
        )

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=fake_info,
        ):
            backend = PinnedIPBackend()
            result = await backend.connect_tcp(
                "mapped.example.test", 443
            )

        self.assertEqual(result, "CONNECTED")
        fake_network.connect_tcp.assert_awaited_once()
        self.assertEqual(
            fake_network.connect_tcp.await_args.kwargs["host"],
            "::ffff:8.8.8.8",
        )


if __name__ == "__main__":
    unittest.main()
