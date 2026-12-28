"""
Sentinel Security - Threat Reporting Tests
Version: 0.7.0 (Development)

Automated tests for scan classification,
reputation interpretation, threat summaries,
and defensive result validation.
"""

import unittest
from copy import deepcopy

from core.threat_reporting import (
    THREAT_CATEGORIES,
    classify_scan,
    generate_threat_summary
)


class TestThreatReporting(unittest.TestCase):

    def make_record(self, scan_type, status):
        """Create a fictional scan history record."""

        return {
            "timestamp": "2026-12-11T11:00:00-05:00",
            "scan_type": scan_type,
            "target": (
                "test.txt"
                if scan_type == "file"
                else "https://example.com"
            ),
            "status": status
        }

    def assert_classification(
        self,
        scan_type,
        status,
        classification,
        reputation_lookup
    ):
        """Verify classification and reputation status."""

        record = self.make_record(scan_type, status)

        self.assertEqual(
            classify_scan(record),
            {
                "classification": classification,
                "reputation_lookup": reputation_lookup
            }
        )

    def test_known_file_threat(self):
        """Classify known threat database matches."""

        self.assert_classification(
            "file",
            "THREAT DETECTED (TEST_THREAT)",
            "known_threat",
            "not_applicable"
        )

    def test_file_no_known_threats(self):
        """Classify files without known hash matches."""

        self.assert_classification(
            "file",
            "No known threats detected",
            "no_indicators_detected",
            "not_applicable"
        )

    def test_unknown_file_status(self):
        """Treat unrecognized file results as inconclusive."""

        self.assert_classification(
            "file",
            "Unknown scan result",
            "inconclusive",
            "not_applicable"
        )

    def test_normal_url_status(self):
        """Classify completed static analysis without warnings."""

        self.assert_classification(
            "url",
            "No suspicious URL indicators detected",
            "no_indicators_detected",
            "not_recorded"
        )

    def test_static_url_warning(self):
        """Preserve suspicious static URL findings."""

        self.assert_classification(
            "url",
            "REVIEW RECOMMENDED | Warnings: "
            "URL does not use HTTPS",
            "review_recommended",
            "not_recorded"
        )

    def test_legacy_url_status(self):
        """Classify insufficient legacy results conservatively."""

        self.assert_classification(
            "url",
            "Static URL analysis completed; "
            "review console warnings",
            "inconclusive",
            "not_recorded"
        )

    def test_malicious_reputation_priority(self):
        """Give malicious reputation findings priority."""

        for local_status in (
            "No suspicious URL indicators detected",
            "REVIEW RECOMMENDED",
            "Unknown scan result"
        ):
            with self.subTest(local_status=local_status):
                self.assert_classification(
                    "url",
                    local_status
                    + " | VirusTotal: malicious=5, "
                    "suspicious=2, harmless=60, undetected=3",
                    "malicious_reputation",
                    "reported"
                )

    def test_suspicious_reputation(self):
        """Flag suspicious reputation detections."""

        self.assert_classification(
            "url",
            "No suspicious URL indicators detected"
            " | VirusTotal: malicious=0, "
            "suspicious=3, harmless=60, undetected=5",
            "review_recommended",
            "reported"
        )

    def test_reputation_no_detected_indicators(self):
        """Interpret recognized reputation results."""

        self.assert_classification(
            "url",
            "No suspicious URL indicators detected"
            " | VirusTotal: malicious=0, "
            "suspicious=0, harmless=65, undetected=4",
            "no_indicators_detected",
            "reported"
        )

    def test_empty_reputation_statistics(self):
        """Treat all-zero reputation results as inconclusive."""

        self.assert_classification(
            "url",
            "No suspicious URL indicators detected"
            " | VirusTotal: malicious=0, "
            "suspicious=0, harmless=0, undetected=0",
            "inconclusive",
            "reported"
        )

    def test_undetected_only_reputation(self):
        """Do not interpret undetected results as harmless."""

        self.assert_classification(
            "url",
            "No suspicious URL indicators detected"
            " | VirusTotal: malicious=0, "
            "suspicious=0, harmless=0, undetected=70",
            "inconclusive",
            "reported"
        )

    def test_failed_reputation_lookup(self):
        """Treat incomplete reputation analysis conservatively."""

        self.assert_classification(
            "url",
            "No suspicious URL indicators detected"
            " | VirusTotal lookup: error",
            "inconclusive",
            "failed"
        )

    def test_failed_lookup_preserves_warnings(self):
        """A failed lookup must not erase static warnings."""

        self.assert_classification(
            "url",
            "REVIEW RECOMMENDED"
            " | Warnings: URL uses an IP address"
            " | VirusTotal lookup: error",
            "review_recommended",
            "failed"
        )

    def test_malformed_reputation_statistics(self):
        """Reject malformed reputation statistics."""

        invalid_results = (
            "VirusTotal: malicious=-1, "
            "suspicious=0, harmless=65, undetected=4",

            "VirusTotal: malicious=unknown, "
            "suspicious=0, harmless=65, undetected=4",

            "VirusTotal: malicious=0, "
            "suspicious=0, harmless=65",

            "VirusTotal: malicious=0, "
            "suspicious=0, harmless=65, undetected=4 extra",

            "VirusTotal lookup: unknown",

            "VirusTotal: malicious=1.5, "
            "suspicious=0, harmless=65, undetected=4"
        )

        for reputation in invalid_results:
            with self.subTest(reputation=reputation):
                self.assert_classification(
                    "url",
                    "No suspicious URL indicators detected"
                    + " | " + reputation,
                    "inconclusive",
                    "unrecognized"
                )

    def test_duplicate_reputation_results(self):
        """Reject ambiguous duplicate reputation sections."""

        self.assert_classification(
            "url",
            "No suspicious URL indicators detected"
            " | VirusTotal: malicious=0, "
            "suspicious=0, harmless=65, undetected=4"
            " | VirusTotal lookup: error",
            "inconclusive",
            "unrecognized"
        )

    def test_unrecognized_status_details(self):
        """Avoid misleading classifications for unknown details."""

        for details in (
            "Unexpected scan result",
            "Warnings: Unexpected warning"
        ):
            with self.subTest(details=details):
                self.assert_classification(
                    "url",
                    "No suspicious URL indicators detected"
                    + " | " + details,
                    "inconclusive",
                    "not_recorded"
                )

    def test_invalid_record_structure(self):
        """Reject scan records that are not dictionaries."""

        for record in (None, [], "invalid", 123):
            with self.subTest(record=record):
                with self.assertRaisesRegex(
                    ValueError,
                    "Invalid scan record format"
                ):
                    classify_scan(record)

    def test_unsupported_scan_type(self):
        """Reject unsupported scan types."""

        for scan_type in ("unknown", "", None, 123):
            with self.subTest(scan_type=scan_type):
                record = self.make_record(
                    scan_type,
                    "No known threats detected"
                )

                with self.assertRaisesRegex(
                    ValueError,
                    "Unsupported scan type"
                ):
                    classify_scan(record)

    def test_invalid_scan_status(self):
        """Reject missing, empty, or non-string statuses."""

        for status in (None, "", "   ", 123, [], {}):
            with self.subTest(status=status):
                record = self.make_record("file", status)

                with self.assertRaisesRegex(
                    ValueError,
                    "Invalid scan status"
                ):
                    classify_scan(record)

        record = self.make_record("file", "Example status")
        del record["status"]

        with self.assertRaisesRegex(
            ValueError,
            "Invalid scan status"
        ):
            classify_scan(record)

    def test_threat_summary(self):
        """Verify classification and reputation totals."""

        history = [
            self.make_record(
                "file",
                "THREAT DETECTED (TEST_THREAT)"
            ),
            self.make_record(
                "file",
                "No known threats detected"
            ),
            self.make_record(
                "url",
                "No suspicious URL indicators detected"
                " | VirusTotal: malicious=5, "
                "suspicious=1, harmless=60, undetected=4"
            ),
            self.make_record(
                "url",
                "REVIEW RECOMMENDED"
                " | VirusTotal lookup: error"
            ),
            self.make_record(
                "url",
                "No suspicious URL indicators detected"
                " | VirusTotal lookup: error"
            ),
            self.make_record(
                "url",
                "No suspicious URL indicators detected"
                " | VirusTotal: invalid statistics"
            )
        ]

        original_history = deepcopy(history)

        summary = generate_threat_summary(history)

        self.assertEqual(
            summary,
            {
                "known_threat": 1,
                "malicious_reputation": 1,
                "review_recommended": 1,
                "no_indicators_detected": 1,
                "inconclusive": 2,
                "total_scans": 6,
                "failed_reputation_lookups": 2,
                "completed_reputation_lookups": 1,
                "unrecognized_reputation_results": 1
            }
        )

        self.assertEqual(
            sum(
                summary[category]
                for category in THREAT_CATEGORIES
            ),
            summary["total_scans"]
        )

        self.assertEqual(history, original_history)

    def test_empty_threat_summary(self):
        """Return zero counts for empty scan history."""

        summary = generate_threat_summary([])

        self.assertEqual(
            summary,
            {
                "known_threat": 0,
                "malicious_reputation": 0,
                "review_recommended": 0,
                "no_indicators_detected": 0,
                "inconclusive": 0,
                "total_scans": 0,
                "failed_reputation_lookups": 0,
                "completed_reputation_lookups": 0,
                "unrecognized_reputation_results": 0
            }
        )

    def test_invalid_history_structure(self):
        """Reject invalid history containers."""

        for history in (None, {}, "invalid", 123):
            with self.subTest(history=history):
                with self.assertRaisesRegex(
                    ValueError,
                    "Invalid scan history format"
                ):
                    generate_threat_summary(history)

    def test_summary_invalid_record(self):
        """Reject malformed records rather than omit them."""

        history = [
            self.make_record(
                "file",
                "No known threats detected"
            ),
            None
        ]

        with self.assertRaisesRegex(
            ValueError,
            "Invalid scan record format"
        ):
            generate_threat_summary(history)


if __name__ == "__main__":
    unittest.main()