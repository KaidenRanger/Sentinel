"""
Sentinel Security - Threat Intelligence Tests
Version: 0.6.0

Tests the VirusTotal integration without making
real network requests.
"""

import unittest
import json
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from core.threat_intel import (
    check_url_reputation,
    NoRedirectHandler
)


class TestThreatIntel(unittest.TestCase):
    """Test Sentinel's threat intelligence module."""

    @patch.dict("os.environ", {}, clear=True)
    def test_missing_api_key(self):
        """Check that a missing API key is handled."""

        result = check_url_reputation("https://example.com")

        self.assertEqual(result["status"], "error")
        self.assertIn("API key", result["message"])

    @patch("core.threat_intel.urlopen")
    @patch.dict(
        "os.environ",
        {"VT_API_KEY": "fake_test_key"}
    )
    def test_network_error(self, mock_urlopen):
        """Check that connection failures are handled."""

        mock_urlopen.side_effect = URLError(
            "Simulated connection failure"
        )

        result = check_url_reputation("https://example.com")

        self.assertEqual(result["status"], "error")
        self.assertIn(
            "Network error or request timed out", result["message"]
        )

    @patch("core.threat_intel.urlopen")
    @patch.dict(
        "os.environ",
        {"VT_API_KEY": "fake_test_key"}
    )
    def test_successful_response(self, mock_urlopen):
         """Check that a successful VirusTotal response is parsed."""
         fake_response = {
             "data": {
                 "attributes": {
                     "last_analysis_stats": {
                         "malicious": 2,
                         "suspicious": 1,
                         "harmless": 65,
                         "undetected": 4
                     }
                 }
             }
         }

         mock_urlopen.return_value.__enter__.return_value.read.return_value = (
             json.dumps(fake_response).encode("utf-8")
         )

         result = check_url_reputation("https://example.com")

         self.assertEqual(result["status"], "success")
         self.assertEqual(result["malicious"], 2)
         self.assertEqual(result["suspicious"], 1)
         self.assertEqual(result["harmless"], 65)
         self.assertEqual(result["undetected"], 4)

    @patch("core.threat_intel.urlopen")
    @patch.dict(
        "os.environ",
        {"VT_API_KEY": "fake_test_key"}
    )
    def test_report_not_found(self, mock_urlopen):
        """Handle a URL with no existing VirusTotal report."""

        mock_urlopen.side_effect = HTTPError(
            url="https://www.virustotal.com",
            code=404,
            msg="Not Found",
            hdrs=None,
            fp=None
        )

        result = check_url_reputation("https://example.com")

        self.assertEqual(result["status"], "error")
        self.assertIn("report", result["message"].lower())
        mock_urlopen.side_effect.close()

    @patch("core.threat_intel.urlopen")
    @patch.dict(
        "os.environ",
        {"VT_API_KEY": "fake_test_key"}
    )
    def test_rate_limit(self, mock_urlopen):
        """Handle VirusTotal API rate limiting."""

        mock_urlopen.side_effect = HTTPError(
            url="https://www.virustotal.com",
            code=429,
            msg="Too Many Requests",
            hdrs=None,
            fp=None
        )

        result = check_url_reputation("https://example.com")

        self.assertEqual(result["status"], "error")
        self.assertTrue(
            "rate limit" in result["message"].lower()
            or "429" in result["message"]
        )
        mock_urlopen.side_effect.close()

    @patch("core.threat_intel.urlopen")
    @patch.dict("os.environ", {"VT_API_KEY": "   "})
    def test_whitespace_api_key(self, mock_urlopen):
        """Verify whitespace-only API keys are rejected."""

        result = check_url_reputation("https://example.com")

        self.assertEqual(result["status"], "error")
        self.assertIn("API key", result["message"])
        mock_urlopen.assert_not_called()

    def assert_invalid_stats(self, stats):
        """Helper for testing invalid VirusTotal statistics."""

        fake_response = {
            "data": {
                "attributes": {
                    "last_analysis_stats": stats
                }
            }
        }

        with patch.dict(
            "os.environ", {"VT_API_KEY": "fake_test_key"}
        ):
            with patch(
                "core.threat_intel.urlopen"
            ) as mock_urlopen:

                mock_urlopen.return_value.__enter__.return_value.read.return_value = (
                    json.dumps(fake_response).encode("utf-8")
                )

                result = check_url_reputation(
                    "https://example.com"
                )

        self.assertEqual(result["status"], "error")
        self.assertEqual(
            result["message"],
            "Unexpected VirusTotal response."
        )

    def test_missing_detection_count(self):
            """Reject responses with missing detection counts."""

            self.assert_invalid_stats({
                "suspicious": 0,
                "harmless": 65,
                "undetected": 4
            })

    def test_negative_detection_count(self):
        """Reject negative detection counts."""

        self.assert_invalid_stats({
            "malicious": -1,
            "suspicious": 0,
            "harmless": 65,
            "undetected": 4
        })

    def test_string_detection_count(self):
        """Reject detection counts stored as strings."""

        self.assert_invalid_stats({
            "malicious": "2",
            "suspicious": 0,
            "harmless": 65,
            "undetected": 4
        })

    def test_boolean_detection_count(self):
        """Reject Boolean values as detection counts."""

        self.assert_invalid_stats({
            "malicious": True,
            "suspicious": 0,
            "harmless": 65,
            "undetected": 4
        })

    def test_invalid_statistics_structure(self):
        """Reject an invalid statistics data structure."""

        self.assert_invalid_stats([])

    def test_redirect_handler_blocks_redirects(self):
        """Verify that the redirect handler rejects redirects."""

        handler = NoRedirectHandler()

        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                result = handler.redirect_request(
                    None,
                    None,
                    code,
                    "Redirect",
                    {},
                    "https://example.com"
                )

                self.assertIsNone(result)

    @patch("core.threat_intel.urlopen")
    @patch.dict("os.environ", {"VT_API_KEY": "fake_test_key"})
    def test_redirect_error_handling(self, mock_urlopen):
        """Verify blocked redirects are handled gracefully."""

        mock_urlopen.side_effect = HTTPError(
            url="https://www.virustotal.com",
            code=302,
            msg="Found",
            hdrs=None,
            fp=None
        )

        result = check_url_reputation("https://example.com")

        self.assertEqual(result["status"], "error")
        self.assertEqual(
            result["message"],
            "VirusTotal redirect blocked for security."
        )

        mock_urlopen.side_effect.close()

if __name__ == "__main__":
    unittest.main()
