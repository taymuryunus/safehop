import socket
import unittest
from unittest.mock import AsyncMock, patch

import httpcore

from app.pinned_backend import PinnedIPBackend
from app.ssrf_guard import inspect_target_host


PUBLIC_IPV4 = (
    socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
    ("93.184.216.34", 443),
)

PRIVATE_IPV4 = (
    socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
    ("10.0.0.5", 443),
)

PUBLIC_IPV6 = (
    socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
    ("2001:4860:4860::8888", 443, 0, 0),
)

PRIVATE_IPV6 = (
    socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
    ("fd00::5", 443, 0, 0),
)


class MixedDNSRecordsTests(unittest.IsolatedAsyncioTestCase):

    def test_guard_rejects_public_ipv4_with_private_ipv6(self):
        with patch(
            "app.ssrf_guard.socket.getaddrinfo",
            return_value=[PUBLIC_IPV4, PRIVATE_IPV6],
        ):
            allowed, reason = inspect_target_host(
                "https://mixed.example.test/"
            )

        self.assertFalse(allowed)
        self.assertEqual(reason, "SSRF_RESOLVED_PRIVATE_IP")

    def test_guard_rejects_public_ipv6_with_private_ipv4(self):
        with patch(
            "app.ssrf_guard.socket.getaddrinfo",
            return_value=[PUBLIC_IPV6, PRIVATE_IPV4],
        ):
            allowed, reason = inspect_target_host(
                "https://mixed.example.test/"
            )

        self.assertFalse(allowed)
        self.assertEqual(reason, "SSRF_RESOLVED_PRIVATE_IP")

    async def test_backend_rejects_public_ipv4_with_private_ipv6(self):
        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock()

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=[PUBLIC_IPV4, PRIVATE_IPV6],
        ):
            backend = PinnedIPBackend()

            with self.assertRaises(httpcore.ConnectError):
                await backend.connect_tcp("mixed.example.test", 443)

        fake_network.connect_tcp.assert_not_awaited()

    async def test_backend_rejects_public_ipv6_with_private_ipv4(self):
        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock()

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=[PUBLIC_IPV6, PRIVATE_IPV4],
        ):
            backend = PinnedIPBackend()

            with self.assertRaises(httpcore.ConnectError):
                await backend.connect_tcp("mixed.example.test", 443)

        fake_network.connect_tcp.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
