"""
Sentinel Security - URL Scanner Tests
Version: 0.6.0

Automated tests for URL validation, security warnings,
malformed URLs, and IPv4/IPv6 address handling.
"""

import unittest
from contextlib import redirect_stdout
from io import StringIO

from core.url_scanner import scan_url


class TestURLScanner(unittest.TestCase):
    """Test Sentinel's URL scanning functionality."""

    def run_scan(self, url):
        """Capture the scanner's printed output."""

        output = StringIO()

        with redirect_stdout(output):
            scan_url(url)

        return output.getvalue()

    def assert_invalid_url(self, url):
        """Verify that invalid URLs are rejected."""

        with redirect_stdout(StringIO()):
            result = scan_url(url, return_details=True)

        self.assertFalse(result)

    def test_http_warning(self):
        result = self.run_scan("http://example.com")
        self.assertIn("does not use HTTPS", result)

    def test_ip_address_warning(self):
        result = self.run_scan(
            "https://192.0.2.1/login"
        )
        self.assertIn("IP address", result)

    def test_invalid_url(self):
        result = self.run_scan("not-a-url")
        self.assertIn("Invalid", result)

    def test_long_url_warning(self):
        url = "https://example.com/" + "a" * 210
        result = self.run_scan(url)
        self.assertIn("unusually long", result)

    def test_punycode_warning(self):
        result = self.run_scan(
            "https://xn--bcher-kva.example"
        )
        self.assertIn("Punycode", result)

    def test_normal_https_url(self):
        """Check that a normal HTTPS URL has no warnings."""

        result = self.run_scan("https://example.com")

        self.assertIn(
            "No suspicious URL indicators detected",
            result
        )

    def test_at_symbol_warning(self):
        """Check that user information is flagged."""

        result = self.run_scan(
            "https://example.com@192.0.2.1/login"
        )

        self.assertIn("user information", result)

    def test_invalid_hostname_characters(self):
        """Reject invalid hostname characters."""

        result = self.run_scan(
            "https://bad_host.example"
        )

        self.assertIn(
            "Invalid hostname characters",
            result
        )

    def test_valid_hyphenated_hostname(self):
        """Accept valid hyphenated hostnames."""

        result = self.run_scan(
            "https://my-site.example"
        )

        self.assertNotIn(
            "Invalid hostname characters",
            result
        )

        self.assertIn(
            "No suspicious URL indicators detected",
            result
        )

    def test_valid_url_returns_true(self):
        """Valid URLs should return True."""

        result = scan_url("https://example.com")
        self.assertTrue(result)

    def test_invalid_url_returns_false(self):
        """Invalid URLs should return False."""

        result = scan_url("not-a-valid-url")
        self.assertFalse(result)

    def test_suspicious_url_returns_true(self):
        """Suspicious but valid URLs should return True."""

        result = scan_url("http://192.168.1.1/login")
        self.assertTrue(result)

    def test_detailed_safe_result(self):
        """Check detailed results for a normal URL."""

        result = scan_url(
            "https://example.com",
            return_details=True
        )

        self.assertIsInstance(result, dict)
        self.assertTrue(result["valid"])

        self.assertEqual(
            result["status"],
            "No suspicious URL indicators detected"
        )

        self.assertEqual(result["warnings"], [])

    def test_detailed_suspicious_url_result(self):
        """Check detailed results for suspicious URLs."""

        result = scan_url(
            "http://192.168.1.1/login",
            return_details=True
        )

        self.assertIsInstance(result, dict)
        self.assertTrue(result["valid"])

        self.assertEqual(
            result["status"],
            "REVIEW RECOMMENDED"
        )

        self.assertIn(
            "URL does not use HTTPS (unencrypted connection)",
            result["warnings"]
        )

        self.assertIn(
            "URL uses an IP address instead of a domain name",
            result["warnings"]
        )

    def test_ipv6_address_warning(self):
        """Accept valid IPv6 addresses and flag them."""

        result = scan_url(
            "https://[2001:db8::1]",
            return_details=True
        )

        self.assertTrue(result["valid"])

        self.assertIn(
            "URL uses an IP address instead of a domain name",
            result["warnings"]
        )

    def test_invalid_ipv6_address(self):
        """Reject malformed IPv6 addresses."""

        self.assert_invalid_url(
            "https://[2001:db8:::1]"
        )

    def test_scoped_ipv6_address(self):
        """Reject IPv6 addresses with scope identifiers."""

        self.assert_invalid_url(
            "https://[fe80::1%25eth0]"
        )

    def test_invalid_port(self):
        """Reject invalid port numbers."""

        for port in ("99999", "-1", "abc"):
            with self.subTest(port=port):
                self.assert_invalid_url(
                    f"https://example.com:{port}"
                )

    def test_valid_port(self):
        """Accept URLs with valid explicit ports."""

        result = self.run_scan(
            "https://example.com:8443"
        )

        self.assertIn("Port: 8443", result)

        self.assertIn(
            "No suspicious URL indicators detected",
            result
        )

    def test_missing_hostname(self):
        """Reject URLs without hostnames."""

        self.assert_invalid_url("https:///login")

    def test_control_characters(self):
        """Reject control characters before parsing."""

        for character in ("\n", "\r", "\t", "\x00", "\x1b"):
            with self.subTest(character=repr(character)):
                self.assert_invalid_url(
                    f"https://exam{character}ple.com"
                )

    def test_invisible_formatting_characters(self):
        """Reject invisible Unicode formatting characters."""

        self.assert_invalid_url(
            "https://exam\u200bple.com"
        )

    def test_embedded_whitespace(self):
        """Reject URLs containing embedded whitespace."""

        self.assert_invalid_url(
            "https://example.com/log in"
        )

    def test_backslash_rejected(self):
        """Reject URLs containing ambiguous backslashes."""

        self.assert_invalid_url(
            "https://example.com\\login"
        )

    def test_invalid_input_types(self):
        """Reject non-string inputs without crashing."""

        for value in (None, 123, [], {}, b"example.com"):
            with self.subTest(value=value):
                self.assert_invalid_url(value)

    def test_invalid_domain_labels(self):
        """Reject malformed DNS hostname labels."""

        for hostname in (
            "-example.com",
            "example-.com",
            "example..com",
            "a" * 64 + ".com"
        ):
            with self.subTest(hostname=hostname):
                self.assert_invalid_url(
                    f"https://{hostname}"
                )

    def test_hostname_length(self):
        """Reject DNS hostnames exceeding the length limit."""

        hostname = ".".join(["a" * 63] * 4)

        self.assert_invalid_url(
            f"https://{hostname}"
        )

    def test_unicode_hostname_warning(self):
        """Flag internationalized hostnames for review."""

        result = scan_url(
            "https://bücher.example",
            return_details=True
        )

        self.assertTrue(result["valid"])

        self.assertIn(
            "URL contains an internationalized hostname",
            result["warnings"]
        )

        self.assertIn(
            "URL contains a Punycode domain label",
            result["warnings"]
        )

    def test_malformed_authority(self):
        """Reject malformed hostname and port structures."""

        for url in (
            "https://[::1]invalid",
            "https://example.com:",
            "https://example.com:443:80"
        ):
            with self.subTest(url=url):
                self.assert_invalid_url(url)

    def test_unsupported_scheme(self):
        """Reject unsupported URL schemes."""

        for url in (
            "ftp://example.com",
            "file:///example.txt",
            "javascript:alert(1)"
        ):
            with self.subTest(url=url):
                self.assert_invalid_url(url)


if __name__ == "__main__":
    unittest.main()