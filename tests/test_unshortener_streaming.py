import asyncio
import unittest
from unittest.mock import patch

from app.unshortener import resolve_redirect_chain


class StreamingTests(unittest.TestCase):

    def test_redirect_resolution_does_not_read_response_body(self):

        class FakeResponse:
            status_code = 200
            headers = {}

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def aread(self):
                raise AssertionError("Response body must not be read")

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
            return_value=(True, None),
        ):
            result = asyncio.run(
                resolve_redirect_chain("https://example.com")
            )

        final_url, hops, reason = result

        self.assertEqual(final_url, "https://example.com")
        self.assertEqual(len(hops), 1)
        self.assertIsNone(reason)
        self.assertEqual(len(fake_client.calls), 1)


if __name__ == "__main__":
    unittest.main()
