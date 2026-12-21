import unittest
from unittest.mock import AsyncMock, patch

import httpx

from app.main import app
from app.schemas import HopRecord


class APITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.transport = httpx.ASGITransport(app=app)
        self.client = httpx.AsyncClient(
            transport=self.transport,
            base_url="http://testserver",
        )

    async def asyncTearDown(self):
        await self.client.aclose()

    async def test_health_returns_ok(self):
        response = await self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")
        self.assertEqual(response.json()["app"], "SafeHop")

    async def test_scan_url_returns_scan_result(self):
        hops = [
            HopRecord(
                step=1,
                url="https://example.com",
                status_code=200,
            )
        ]

        with patch(
            "app.main.resolve_redirect_chain",
            new_callable=AsyncMock,
            return_value=("https://example.com", hops, None),
        ):
            response = await self.client.post(
                "/scan/url",
                json={"url": "https://example.com"},
            )

        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertEqual(data["input_url"], "https://example.com")
        self.assertEqual(data["final_url"], "https://example.com")
        self.assertEqual(data["redirect_count"], 0)
        self.assertEqual(data["risk_score"], 0)
        self.assertEqual(data["risk_level"], "low")
        self.assertEqual(data["url_category"], "unknown")

    async def test_scan_url_rejects_missing_url(self):
        response = await self.client.post(
            "/scan/url",
            json={},
        )

        self.assertEqual(response.status_code, 422)

    async def test_scan_url_rejects_invalid_scheme(self):
        response = await self.client.post(
            "/scan/url",
            json={"url": "ftp://example.com"},
        )

        self.assertEqual(response.status_code, 422)

    async def test_scan_url_rejects_invalid_json(self):
        response = await self.client.post(
            "/scan/url",
            content="{invalid",
            headers={"content-type": "application/json"},
        )

        self.assertEqual(response.status_code, 400)


    async def test_scan_qr_rejects_missing_file(self):
        response = await self.client.post("/scan/qr")

        self.assertEqual(response.status_code, 400)

    async def test_scan_qr_rejects_oversized_file(self):
        with patch("app.main.settings") as settings:
            settings.max_qr_file_bytes = 4

            response = await self.client.post(
                "/scan/qr",
                files={"file": ("large.png", b"12345", "image/png")},
            )

        self.assertEqual(response.status_code, 413)

    async def test_scan_qr_classifies_extracted_url_when_redirect_fails(self):
        with patch(
            "app.main.extract_url_from_qr_bytes",
            return_value="https://paypal.com/login",
        ), patch(
            "app.main.resolve_redirect_chain",
            new_callable=AsyncMock,
            return_value=(None, [], "DNS_RESOLUTION_FAILED"),
        ):
            response = await self.client.post(
                "/scan/qr",
                files={"file": ("qr.png", b"fake-image", "image/png")},
            )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIsNone(data["final_url"])
        self.assertEqual(data["input_url"], "https://paypal.com/login")
        self.assertEqual(data["url_category"], "finance")

    async def test_scan_qr_returns_error_for_invalid_qr(self):
        from app.qr_reader import QRDecodeError

        with patch(
            "app.main.extract_url_from_qr_bytes",
            side_effect=QRDecodeError("Geçersiz QR"),
        ):
            response = await self.client.post(
                "/scan/qr",
                files={"file": ("invalid.png", b"image-data", "image/png")},
            )

        self.assertEqual(response.status_code, 400)
        self.assertIn("Geçersiz QR", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
