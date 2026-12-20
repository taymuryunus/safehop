import socket
import unittest
from unittest.mock import AsyncMock, patch

import httpcore

from app.pinned_backend import PinnedIPBackend


class PinnedBackendTests(unittest.IsolatedAsyncioTestCase):

    async def test_connects_to_validated_public_ip(self):
        fake_info = [
            (2, 1, 6, "", ("93.184.216.34", 443))
        ]

        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock(return_value="CONNECTED")
        fake_network.connect_unix_socket = AsyncMock()

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=fake_info,
        ):
            backend = PinnedIPBackend()
            result = await backend.connect_tcp("example.com", 443)

        self.assertEqual(result, "CONNECTED")
        fake_network.connect_tcp.assert_awaited_once()

        args = fake_network.connect_tcp.await_args.kwargs
        self.assertEqual(args["host"], "93.184.216.34")
        self.assertEqual(args["port"], 443)

    async def test_rejects_private_ip_from_dns(self):
        fake_info = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("10.0.0.5", 443)),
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
                await backend.connect_tcp("example.com", 443)

        fake_network.connect_tcp.assert_not_awaited()

    async def test_dns_failure_does_not_connect(self):
        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock()

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            side_effect=socket.gaierror("DNS failure"),
        ):
            backend = PinnedIPBackend()

            with self.assertRaises(httpcore.ConnectError):
                await backend.connect_tcp("example.com", 443)

        fake_network.connect_tcp.assert_not_awaited()

    async def test_dns_timeout_raises_connect_timeout(self):
        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock()

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.anyio.to_thread.run_sync",
            side_effect=TimeoutError("DNS timeout"),
        ):
            backend = PinnedIPBackend()

            with self.assertRaises(httpcore.ConnectTimeout):
                await backend.connect_tcp(
                    "example.com",
                    443,
                    timeout=0.01,
                )

        fake_network.connect_tcp.assert_not_awaited()


    async def test_falls_back_to_second_public_ip(self):
        fake_info = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("1.1.1.1", 443)),
        ]

        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock(
            side_effect=[
                httpcore.ConnectError("First IP failed"),
                "CONNECTED",
            ]
        )

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=fake_info,
        ):
            backend = PinnedIPBackend()
            result = await backend.connect_tcp("example.com", 443)

        self.assertEqual(result, "CONNECTED")
        self.assertEqual(fake_network.connect_tcp.await_count, 2)

        attempted_hosts = [
            call.kwargs["host"]
            for call in fake_network.connect_tcp.await_args_list
        ]
        self.assertEqual(
            attempted_hosts,
            ["93.184.216.34", "1.1.1.1"],
        )



    async def test_falls_back_after_connect_timeout(self):
        fake_info = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("1.1.1.1", 443)),
        ]

        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock(
            side_effect=[
                httpcore.ConnectTimeout("First IP timed out"),
                "CONNECTED",
            ]
        )

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=fake_info,
        ):
            backend = PinnedIPBackend()
            result = await backend.connect_tcp("example.com", 443)

        self.assertEqual(result, "CONNECTED")
        self.assertEqual(fake_network.connect_tcp.await_count, 2)

        attempted_hosts = [
            call.kwargs["host"]
            for call in fake_network.connect_tcp.await_args_list
        ]
        self.assertEqual(
            attempted_hosts,
            ["93.184.216.34", "1.1.1.1"],
        )



    async def test_does_not_fallback_on_unexpected_error(self):
        fake_info = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("1.1.1.1", 443)),
        ]

        fake_network = type("FakeNetwork", (), {})()
        fake_network.connect_tcp = AsyncMock(
            side_effect=RuntimeError("Unexpected programming error")
        )

        with patch(
            "app.pinned_backend.AnyIOBackend",
            return_value=fake_network,
        ), patch(
            "app.pinned_backend.socket.getaddrinfo",
            return_value=fake_info,
        ):
            backend = PinnedIPBackend()

            with self.assertRaisesRegex(
                RuntimeError,
                "Unexpected programming error",
            ):
                await backend.connect_tcp("example.com", 443)

        fake_network.connect_tcp.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
