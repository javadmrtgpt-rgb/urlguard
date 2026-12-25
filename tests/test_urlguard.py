import unittest
from unittest.mock import patch

import urlguard


class URLParsingTests(unittest.TestCase):
    def test_origin_discards_path_query_and_fragment(self):
        parsed = urlguard._parse_url("https://example.com:8443/private?token=secret#part")
        self.assertEqual(urlguard._origin_url(parsed), "https://example.com:8443/")

    def test_ipv6_origin_is_bracketed(self):
        parsed = urlguard._parse_url("https://[2606:4700:4700::1111]/path")
        self.assertEqual(urlguard._origin_url(parsed), "https://[2606:4700:4700::1111]/")

    def test_non_http_schemes_are_rejected(self):
        with self.assertRaises(ValueError):
            urlguard._parse_url("file:///etc/passwd")

    def test_embedded_credentials_are_rejected(self):
        with self.assertRaises(ValueError):
            urlguard._parse_url("https://user:password@example.com/")


class TargetSafetyTests(unittest.TestCase):
    def test_private_address_is_refused(self):
        with self.assertRaises(urlguard.UnsafeTarget):
            urlguard._resolve_public("127.0.0.1", 443)

    @patch("urlguard.socket.getaddrinfo")
    def test_non_public_dns_answer_is_refused(self, getaddrinfo):
        getaddrinfo.return_value = [(2, 1, 6, "", ("10.0.0.4", 443))]
        with self.assertRaises(urlguard.UnsafeTarget):
            urlguard._resolve_public("example.test", 443)

    @patch("urlguard.socket.getaddrinfo")
    def test_public_dns_answer_is_returned(self, getaddrinfo):
        getaddrinfo.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        self.assertEqual(urlguard._resolve_public("example.test", 443), ["93.184.216.34"])


class HeaderTests(unittest.TestCase):
    def test_missing_security_headers_are_reported(self):
        report = urlguard.Report("https://example.test", "https://example.test/")
        urlguard._check_headers(report, [("Content-Type", "text/html")], True)
        checks = {finding.check for finding in report.findings}
        self.assertTrue({"hsts", "content-security-policy", "content-type-options", "referrer-policy"}.issubset(checks))

    def test_good_headers_do_not_report_missing_hsts_or_csp(self):
        report = urlguard.Report("https://example.test", "https://example.test/")
        urlguard._check_headers(report, [
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Permissions-Policy", "camera=()"),
        ], True)
        checks = {finding.check for finding in report.findings}
        self.assertNotIn("hsts", checks)
        self.assertNotIn("content-security-policy", checks)
        self.assertNotIn("clickjacking", checks)

    def test_http_is_flagged(self):
        report = urlguard.Report("http://example.test", "http://example.test/")
        urlguard._check_headers(report, [], False)
        self.assertIn("https", {finding.check for finding in report.findings})


if __name__ == "__main__":
    unittest.main()
