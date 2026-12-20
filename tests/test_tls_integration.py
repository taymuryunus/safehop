import asyncio
import shutil
import socket
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from app.pinned_backend import PinnedIPBackend


class TLSIntegrationTests(unittest.IsolatedAsyncioTestCase):

    async def test_tls_verifies_original_hostname_and_preserves_sni(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("OpenSSL bulunamadı.")

        with tempfile.TemporaryDirectory() as temp_dir:
            cert_path = Path(temp_dir) / "cert.pem"
            key_path = Path(temp_dir) / "key.pem"

            subprocess.run(
                [
                    openssl, "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes",
                    "-keyout", str(key_path),
                    "-out", str(cert_path),
                    "-days", "1",
                    "-subj", "/CN=safehop.test",
                    "-addext", "subjectAltName=DNS:safehop.test",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(
                certfile=str(cert_path),
                keyfile=str(key_path),
            )

            received_sni = []
            server_context.set_servername_callback(
                lambda ssl_object, server_name, context:
                    received_sni.append(server_name)
            )

            received_requests = []

            async def handle_client(reader, writer):
                try:
                    request = await reader.readuntil(b"\r\n\r\n")
                    received_requests.append(
                        request.decode("latin-1")
                    )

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
                ssl=server_context,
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

            transport = httpx.AsyncHTTPTransport(
                verify=str(cert_path),
                trust_env=False,
            )
            transport._pool._network_backend = PinnedIPBackend()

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
                            f"https://safehop.test:{port}/tls-check"
                        )

                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.text, "OK")
                self.assertIn("safehop.test", received_sni)
                self.assertEqual(len(received_requests), 1)

            finally:
                server.close()
                await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
