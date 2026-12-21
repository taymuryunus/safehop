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

    def test_brand_impersonation_in_domain_is_detected(self) -> None:
        url = "https://paypal.com.security-check.example.org/login"
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertIn("BRAND_IMPERSONATION", {s.code for s in signals})

    def test_brand_name_in_subdomain_is_detected(self) -> None:
        url = "https://paypal.secure.example.org/login"
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertIn("BRAND_IMPERSONATION", {s.code for s in signals})

    def test_official_brand_domain_is_not_impersonation(self) -> None:
        url = "https://paypal.com/login"
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_IMPERSONATION", {s.code for s in signals})


    def test_binance_impersonation_in_domain_is_detected(self) -> None:
        url = "https://binance-login.com/signin"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertIn("BRAND_IMPERSONATION", {s.code for s in signals})

    def test_official_binance_domain_is_not_impersonation(self) -> None:
        url = "https://binance.com"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_IMPERSONATION", {s.code for s in signals})

    def test_brand_in_registered_domain_is_detected(self) -> None:
        url = "https://paypal-login.com/signin"
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertIn("BRAND_IMPERSONATION", {s.code for s in signals})

    def test_brand_in_path_does_not_trigger_impersonation(self) -> None:
        url = "https://example.org/login/paypal"
        score, level, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_IMPERSONATION", {s.code for s in signals})



    def test_brand_name_inside_unrelated_word_does_not_trigger(self) -> None:
        hops = [HopRecord(step=1, url="https://notpaypal.com/login", status_code=200)]
        _, _, signals = evaluate_risk(
            input_url="https://notpaypal.com/login",
            final_url="https://notpaypal.com/login",
            hops=hops,
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_IMPERSONATION", {signal.code for signal in signals})


    def test_hyphenated_unrelated_word_does_not_trigger_impersonation(self) -> None:
        url = "https://not-paypal.com/login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_IMPERSONATION", {signal.code for signal in signals})

    def test_brand_in_middle_of_hyphenated_domain_does_not_trigger(self) -> None:
        url = "https://secure-paypal-login.com/login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_IMPERSONATION", {signal.code for signal in signals})

    def test_lookalike_brand_domain_is_detected(self) -> None:
        url = "https://paypa1.com/login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertIn("BRAND_LOOKALIKE", {s.code for s in signals})

    def test_brand_name_in_path_does_not_trigger_lookalike(self) -> None:
        url = "https://example.org/login/paypa1"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_LOOKALIKE", {s.code for s in signals})


    def test_exact_brand_inside_hyphenated_domain_is_not_lookalike(self) -> None:
        url = "https://secure-paypal-login.com/login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        self.assertNotIn("BRAND_LOOKALIKE", {signal.code for signal in signals})

    def test_official_brand_subdomain_is_not_impersonation(self) -> None:
        url = "https://secure.paypal.com/login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        codes = {s.code for s in signals}
        self.assertNotIn("BRAND_IMPERSONATION", codes)
        self.assertNotIn("BRAND_LOOKALIKE", codes)

    def test_official_domain_followed_by_evil_domain_is_detected(self) -> None:
        url = "https://paypal.com.evil.org/login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        codes = {s.code for s in signals}
        self.assertIn("BRAND_IMPERSONATION", codes)


    def test_brand_impersonation_does_not_double_count_lookalike(self) -> None:
        url = "https://paypal-login.com/signin"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        codes = {s.code for s in signals}
        self.assertIn("BRAND_IMPERSONATION", codes)
        self.assertNotIn("BRAND_LOOKALIKE", codes)


    def test_hostname_case_does_not_trigger_brand_impersonation(self) -> None:
        url = "https://PAYPAL.COM/login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        codes = {s.code for s in signals}
        self.assertNotIn("BRAND_IMPERSONATION", codes)
        self.assertNotIn("BRAND_LOOKALIKE", codes)

    def test_trailing_dot_does_not_trigger_brand_impersonation(self) -> None:
        url = "https://paypal.com./login"
        _, _, signals = evaluate_risk(
            input_url=url,
            final_url=url,
            hops=[HopRecord(step=1, url=url, status_code=200)],
            blocked_reason=None,
        )
        codes = {s.code for s in signals}
        self.assertNotIn("BRAND_IMPERSONATION", codes)
        self.assertNotIn("BRAND_LOOKALIKE", codes)


    def test_trailing_dot_does_not_create_domain_shift(self) -> None:
        input_url = "https://paypal.com/login"
        final_url = "https://paypal.com./login"
        _, _, signals = evaluate_risk(
            input_url=input_url,
            final_url=final_url,
            hops=[
                HopRecord(step=1, url=input_url, status_code=301),
                HopRecord(step=2, url=final_url, status_code=200),
            ],
            blocked_reason=None,
        )
        self.assertNotIn("DOMAIN_SHIFT", {s.code for s in signals})

    def test_hostname_case_does_not_create_domain_shift(self) -> None:
        input_url = "https://paypal.com/login"
        final_url = "https://PAYPAL.COM/login"
        _, _, signals = evaluate_risk(
            input_url=input_url,
            final_url=final_url,
            hops=[
                HopRecord(step=1, url=input_url, status_code=301),
                HopRecord(step=2, url=final_url, status_code=200),
            ],
            blocked_reason=None,
        )
        self.assertNotIn("DOMAIN_SHIFT", {s.code for s in signals})


    def test_subdomain_change_does_not_create_domain_shift(self) -> None:
        input_url = "https://login.example.com"
        final_url = "https://www.example.com"
        _, _, signals = evaluate_risk(
            input_url=input_url,
            final_url=final_url,
            hops=[
                HopRecord(step=1, url=input_url, status_code=301),
                HopRecord(step=2, url=final_url, status_code=200),
            ],
            blocked_reason=None,
        )
        self.assertNotIn("DOMAIN_SHIFT", {s.code for s in signals})

    def test_different_registered_domains_with_co_uk_create_domain_shift(self) -> None:
        input_url = "https://example.co.uk"
        final_url = "https://evil.co.uk"
        _, _, signals = evaluate_risk(
            input_url=input_url,
            final_url=final_url,
            hops=[
                HopRecord(step=1, url=input_url, status_code=301),
                HopRecord(step=2, url=final_url, status_code=200),
            ],
            blocked_reason=None,
        )
        self.assertIn("DOMAIN_SHIFT", {s.code for s in signals})

if __name__ == "__main__":
    unittest.main()
