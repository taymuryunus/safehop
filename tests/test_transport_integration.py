import asyncio
import socket
import unittest
from unittest.mock import patch

import httpx

from app.pinned_backend import PinnedIPBackend


class TransportIntegrationTests(unittest.IsolatedAsyncioTestCase):

    async def test_httpx_uses_pinned_backend(self):
        received_requests = []

        async def handle_client(reader, writer):
            try:
                request = await reader.readuntil(b"\r\n\r\n")
                received_requests.append(request.decode("latin-1"))

                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"OK"
                )
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(
            handle_client,
            "127.0.0.1",
            0,
        )

        port = server.sockets[0].getsockname()[1]
        original_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host, requested_port, *args, **kwargs):
            if host == "safehop.test":
                return [
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        ("127.0.0.1", requested_port),
                    )
                ]

            return original_getaddrinfo(
                host, requested_port, *args, **kwargs
            )

        backend = PinnedIPBackend()
        transport = httpx.AsyncHTTPTransport(trust_env=False)
        transport._pool._network_backend = backend

        try:
            with patch(
                "app.pinned_backend.socket.getaddrinfo",
                side_effect=fake_getaddrinfo,
            ), patch.object(
                PinnedIPBackend,
                "_is_safe_ip",
                staticmethod(lambda ip: ip == "127.0.0.1"),
            ):
                async with httpx.AsyncClient(
                    transport=transport,
                    trust_env=False,
                    timeout=5,
                ) as client:
                    response = await client.get(
                        f"http://safehop.test:{port}/integration"
                    )

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.text, "OK")
            self.assertEqual(len(received_requests), 1)
            self.assertIn(
                f"Host: safehop.test:{port}".lower(),
                received_requests[0].lower(),
            )

        finally:
            server.close()
            await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
