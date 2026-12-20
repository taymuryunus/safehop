import unittest

from app.qr_reader import QRDecodeError, extract_url_from_qr_bytes
from app.risk_engine import evaluate_risk
from app.schemas import HopRecord, RiskLevel


class RiskEngineTests(unittest.TestCase):
    def test_clean_https_url_is_low_risk(self) -> None:
        hops = [HopRecord(step=1, url="https://example.com", status_code=200)]
        score, level, signals = evaluate_risk(
            input_url="https://example.com",
            final_url="https://example.com",
            hops=hops,
            blocked_reason=None,
        )
        self.assertEqual(score, 0)
        self.assertEqual(level, RiskLevel.LOW)
        self.assertEqual(signals, [])

    def test_shortener_domain_shift_and_ip_host_raise_risk(self) -> None:
        hops = [
            HopRecord(
                step=1,
                url="https://bit.ly/abc",
                status_code=302,
                location="http://93.184.216.34",
            ),
            HopRecord(step=2, url="http://93.184.216.34", status_code=200),
        ]
        score, level, signals = evaluate_risk(
            input_url="https://bit.ly/abc",
            final_url="http://93.184.216.34",
            hops=hops,
            blocked_reason=None,
        )
        codes = {s.code for s in signals}
        self.assertIn("SHORTENER", codes)
        self.assertIn("DOMAIN_SHIFT", codes)
        self.assertIn("IP_HOST", codes)
        self.assertIn("NO_HTTPS", codes)
        self.assertGreaterEqual(score, 60)
        self.assertEqual(level, RiskLevel.HIGH)

    def test_punycode_and_at_symbol_detected(self) -> None:
        url = "https://user:pass@xn--exmple-cua.com/login"
        hops = [HopRecord(step=1, url=url, status_code=200)]
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=hops,
            blocked_reason=None,
        )
        codes = {s.code for s in signals}
        self.assertIn("PUNYCODE_DOMAIN", codes)
        self.assertIn("AT_SYMBOL_URL", codes)
        self.assertEqual(level, RiskLevel.MEDIUM)

    def test_qr_reader_rejects_empty_and_invalid_bytes(self) -> None:
        with self.assertRaises(QRDecodeError):
            extract_url_from_qr_bytes(b"")
        with self.assertRaises(QRDecodeError):
            extract_url_from_qr_bytes(b"not-an-image")



    def test_at_symbol_in_path_does_not_raise_risk(self) -> None:
        url = "https://example.com/contact@support"
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("AT_SYMBOL_URL", {s.code for s in signals})

    def test_dns_resolution_failure_does_not_raise_threat_score(self) -> None:
        url = "https://example.com"
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[],
            blocked_reason="SSRF koruması isteği engelledi: DNS_RESOLUTION_FAILED",
        )
        self.assertEqual(score, 0)
        self.assertEqual(level, RiskLevel.LOW)
        self.assertNotIn("SSRF_BLOCKED", {s.code for s in signals})
        self.assertNotIn("RESOLUTION_ERROR", {s.code for s in signals})

if __name__ == "__main__":
    unittest.main()
