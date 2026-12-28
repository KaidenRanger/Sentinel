"""
Sentinel Security - Reporting Engine Tests
Version: 0.7.0 (Development)

Automated tests for report generation, record validation,
privacy protection, JSON export, and threat reporting.
"""

import json
import tempfile
import unittest
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch

from core.reporting import (
    generate_report,
    validate_scan_record,
    export_report
)


class TestReporting(unittest.TestCase):

    def setUp(self):
        """Create sample scan history for testing."""

        self.history = [
            {
                "timestamp": "2026-12-07T14:30:00-05:00",
                "scan_type": "file",
                "target": "sentinel_test.txt",
                "status": "THREAT DETECTED (TEST_THREAT)"
            },
            {
                "timestamp": "2026-12-07T14:35:00-05:00",
                "scan_type": "url",
                "target": "https://example.com",
                "status": "No suspicious URL indicators detected"
            }
        ]

    def test_report_metadata(self):
        """Verify report and application version information."""

        report = generate_report(self.history)

        self.assertEqual(report["report_version"], "1.1")
        self.assertEqual(report["sentinel_version"], "0.7.0")

    def test_report_timestamp(self):
        """Verify that the report timestamp is timezone-aware."""

        report = generate_report(self.history)

        timestamp = datetime.fromisoformat(
            report["generated_at"]
        )

        self.assertIsNotNone(timestamp.utcoffset())

    def test_report_summary(self):
        """Verify total, file, and URL scan counts."""

        report = generate_report(self.history)

        self.assertEqual(
            report["summary"],
            {
                "total_scans": 2,
                "file_scans": 1,
                "url_scans": 1
            }
        )

    def test_report_scan_records(self):
        """Verify that classified scan records are included."""

        report = generate_report(self.history)

        expected_scans = [
            {
                **self.history[0],
                "classification": "known_threat",
                "reputation_lookup": "not_applicable"
            },
            {
                **self.history[1],
                "classification": "no_indicators_detected",
                "reputation_lookup": "not_recorded"
            }
        ]

        self.assertEqual(report["scans"], expected_scans)

    def test_empty_history(self):
        """Allow report generation from empty history."""

        report = generate_report([])

        self.assertEqual(
            report["summary"],
            {
                "total_scans": 0,
                "file_scans": 0,
                "url_scans": 0
            }
        )

        self.assertEqual(report["scans"], [])

    def test_invalid_history_structure(self):
        """Reject history that is not a list."""

        for history in (None, {}, "invalid", 123):
            with self.subTest(history=history):
                with self.assertRaisesRegex(
                    ValueError,
                    "Invalid scan history format"
                ):
                    generate_report(history)

    def test_invalid_record_structure(self):
        """Reject records that are not dictionaries."""

        with self.assertRaisesRegex(
            ValueError,
            "Invalid scan record format"
        ):
            generate_report([None])

    def test_missing_record_fields(self):
        """Reject records missing required fields."""

        for field in (
            "timestamp",
            "scan_type",
            "target",
            "status"
        ):
            with self.subTest(field=field):
                record = self.history[0].copy()
                del record[field]

                with self.assertRaisesRegex(
                    ValueError,
                    "Invalid scan record field"
                ):
                    validate_scan_record(record)

    def test_invalid_record_field_types(self):
        """Reject non-string record fields."""

        for value in (None, 123, [], {}):
            with self.subTest(value=value):
                record = self.history[0].copy()
                record["target"] = value

                with self.assertRaises(ValueError):
                    validate_scan_record(record)

    def test_empty_record_fields(self):
        """Reject empty and whitespace-only fields."""

        for value in ("", "   "):
            with self.subTest(value=value):
                record = self.history[0].copy()
                record["status"] = value

                with self.assertRaises(ValueError):
                    validate_scan_record(record)

    def test_unsupported_scan_type(self):
        """Reject unsupported scan types."""

        record = self.history[0].copy()
        record["scan_type"] = "unknown"

        with self.assertRaisesRegex(
            ValueError,
            "Unsupported scan type"
        ):
            validate_scan_record(record)

    def test_url_privacy_protection(self):
        """Remove sensitive URL information from reports."""

        record = self.history[1].copy()

        record["target"] = (
            "https://user:password@example.com/"
            "login?token=abc123#session456"
        )

        report = generate_report([record])

        self.assertEqual(
            report["scans"][0]["target"],
            "https://example.com/login"
        )

    def test_original_history_preserved(self):
        """Ensure report generation does not modify history."""

        self.history[1]["target"] = (
            "https://example.com/login?token=abc123"
        )

        original_history = deepcopy(self.history)

        report = generate_report(self.history)

        self.assertEqual(self.history, original_history)

        report["scans"][0]["status"] = "Modified"

        self.assertEqual(self.history, original_history)

    def test_unexpected_fields_excluded(self):
        """Exclude unnecessary fields from exported records."""

        record = self.history[0].copy()
        record["private_note"] = "Example private information"

        report = generate_report([record])

        self.assertNotIn(
            "private_note",
            report["scans"][0]
        )


class TestReportExport(unittest.TestCase):

    def setUp(self):
        """Create an isolated report testing directory."""

        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)

        self.directory = Path(self.temp_directory.name)

        self.history = [
            {
                "timestamp": "2026-12-07T14:30:00-05:00",
                "scan_type": "file",
                "target": "sentinel_test.txt",
                "status": "THREAT DETECTED (TEST_THREAT)"
            },
            {
                "timestamp": "2026-12-07T14:35:00-05:00",
                "scan_type": "url",
                "target": "https://example.com",
                "status": "No suspicious URL indicators detected"
            }
        ]

    def test_export_custom_destination(self):
        """Verify export to a specified JSON file."""

        destination = self.directory / "report.json"

        self.assertFalse(
            destination.exists(),
            "Report already exists before export."
        )

        result = export_report(
            self.history,
            destination
        )

        self.assertEqual(result, destination)
        self.assertTrue(destination.is_file())

        with destination.open(
            "r",
            encoding="utf-8"
        ) as file:
            report = json.load(file)

        self.assertEqual(report["summary"]["total_scans"], 2)

        expected_scans = [
            {
                **self.history[0],
                "classification": "known_threat",
                "reputation_lookup": "not_applicable"
            },
            {
                **self.history[1],
                "classification": "no_indicators_detected",
                "reputation_lookup": "not_recorded"
            }
        ]

        self.assertEqual(report["scans"], expected_scans)

    def test_export_default_destination(self):
        """Verify automatic directory and filename creation."""

        reports_directory = self.directory / "reports"

        with patch(
            "core.reporting.REPORTS_DIRECTORY",
            reports_directory
        ):
            destination = export_report(self.history)

        self.assertTrue(reports_directory.is_dir())
        self.assertTrue(destination.is_file())
        self.assertEqual(destination.parent, reports_directory)

        self.assertRegex(
            destination.name,
            r"^sentinel_report_\d{8}_\d{6}_\d{6}\.json$"
        )

    def test_export_prevents_overwrite(self):
        """Protect existing reports from replacement."""

        destination = self.directory / "existing.json"

        destination.write_text(
            "Original report",
            encoding="utf-8"
        )

        with self.assertRaises(FileExistsError):
            export_report(self.history, destination)

        self.assertEqual(
            destination.read_text(encoding="utf-8"),
            "Original report"
        )

    def test_export_invalid_extension(self):
        """Reject destinations without a JSON extension."""

        destination = self.directory / "report.txt"

        with self.assertRaisesRegex(
            ValueError,
            "Report destination must be a JSON file"
        ):
            export_report(self.history, destination)

        self.assertFalse(destination.exists())

    def test_export_invalid_history(self):
        """Prevent file creation when history is invalid."""

        destination = self.directory / "invalid.json"

        with self.assertRaises(ValueError):
            export_report([None], destination)

        self.assertFalse(destination.exists())

    def test_export_empty_history(self):
        """Verify that empty history can be exported."""

        destination = self.directory / "empty.json"

        export_report([], destination)

        with destination.open(
            "r",
            encoding="utf-8"
        ) as file:
            report = json.load(file)

        self.assertEqual(report["summary"]["total_scans"], 0)
        self.assertEqual(report["scans"], [])

    def test_export_url_privacy(self):
        """Prevent sensitive URL components from being exported."""

        destination = self.directory / "privacy.json"

        self.history[1]["target"] = (
            "https://demo:examplepassword@example.com/"
            "login?token=exampletoken#examplesession"
        )

        export_report(self.history, destination)

        content = destination.read_text(encoding="utf-8")

        self.assertNotIn("examplepassword", content)
        self.assertNotIn("exampletoken", content)
        self.assertNotIn("examplesession", content)

        report = json.loads(content)

        self.assertEqual(
            report["scans"][1]["target"],
            "https://example.com/login"
        )

    def test_export_missing_parent_directory(self):
        """Handle nonexistent custom destination directories."""

        destination = (
            self.directory / "missing" / "report.json"
        )

        with self.assertRaises(FileNotFoundError):
            export_report(self.history, destination)

        self.assertFalse(destination.exists())

    def test_export_permission_failure(self):
        """Handle file creation permission failures."""

        destination = self.directory / "denied.json"

        with patch(
            "core.reporting.Path.open",
            side_effect=PermissionError("Access denied")
        ):
            with self.assertRaises(PermissionError):
                export_report(self.history, destination)

        self.assertFalse(destination.exists())

    def test_export_write_failure_cleanup(self):
        """Remove incomplete reports after write failures."""

        destination = self.directory / "incomplete.json"

        @contextmanager
        def failing_file():
            with open(
                destination,
                "x",
                encoding="utf-8"
            ) as file:

                def fail_write(content):
                    file.write(content[:10])
                    raise OSError("Simulated write failure")

                writer = Mock()
                writer.write.side_effect = fail_write

                yield writer

        with patch(
            "core.reporting.Path.open",
            return_value=failing_file()
        ):
            with self.assertRaisesRegex(
                OSError,
                "Simulated write failure"
            ):
                export_report(self.history, destination)

        self.assertFalse(destination.exists())


class TestThreatReportIntegration(unittest.TestCase):

    def make_record(self, scan_type, status):
        """Create fictional scan records for integration testing."""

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

    def make_history(self):
        """Create history containing different security findings."""

        return [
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
                "No suspicious URL indicators detected"
                " | VirusTotal: malicious=0, "
                "suspicious=3, harmless=60, undetected=4"
            ),
            self.make_record(
                "url",
                "REVIEW RECOMMENDED"
                " | Warnings: URL does not use HTTPS"
                " | VirusTotal lookup: error"
            ),
            self.make_record(
                "url",
                "No suspicious URL indicators detected"
                " | VirusTotal lookup: error"
            ),
            self.make_record(
                "url",
                "Static URL analysis completed; "
                "review console warnings"
            ),
            self.make_record(
                "url",
                "No suspicious URL indicators detected"
                " | VirusTotal: invalid statistics"
            )
        ]

    def test_integrated_threat_summary(self):
        """Verify threat statistics in generated reports."""

        history = self.make_history()

        report = generate_report(history)

        self.assertEqual(
            report["summary"],
            {
                "total_scans": 8,
                "file_scans": 2,
                "url_scans": 6
            }
        )

        self.assertEqual(
            report["threat_summary"],
            {
                "known_threat": 1,
                "malicious_reputation": 1,
                "review_recommended": 2,
                "no_indicators_detected": 1,
                "inconclusive": 3,
                "total_scans": 8,
                "failed_reputation_lookups": 2,
                "completed_reputation_lookups": 2,
                "unrecognized_reputation_results": 1
            }
        )

    def test_integrated_scan_classifications(self):
        """Verify individual classifications and lookup statuses."""

        report = generate_report(self.make_history())

        expected_results = [
            ("known_threat", "not_applicable"),
            ("no_indicators_detected", "not_applicable"),
            ("malicious_reputation", "reported"),
            ("review_recommended", "reported"),
            ("review_recommended", "failed"),
            ("inconclusive", "failed"),
            ("inconclusive", "not_recorded"),
            ("inconclusive", "unrecognized")
        ]

        actual_results = [
            (
                record["classification"],
                record["reputation_lookup"]
            )
            for record in report["scans"]
        ]

        self.assertEqual(actual_results, expected_results)

    def test_integrated_empty_threat_summary(self):
        """Verify zero threat counts for empty history."""

        report = generate_report([])

        self.assertEqual(
            report["threat_summary"],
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

        self.assertEqual(report["scans"], [])

    def test_existing_classification_fields_ignored(self):
        """Recalculate classifications instead of trusting stored fields."""

        record = self.make_record(
            "file",
            "THREAT DETECTED (TEST_THREAT)"
        )

        record["classification"] = "no_indicators_detected"
        record["reputation_lookup"] = "reported"

        original_record = deepcopy(record)

        report = generate_report([record])

        self.assertEqual(
            report["scans"][0]["classification"],
            "known_threat"
        )

        self.assertEqual(
            report["scans"][0]["reputation_lookup"],
            "not_applicable"
        )

        self.assertEqual(
            report["threat_summary"]["known_threat"],
            1
        )

        self.assertEqual(record, original_record)

    def test_export_integrated_threat_report(self):
        """Verify that exported JSON preserves threat findings."""

        history = self.make_history()
        original_history = deepcopy(history)

        with tempfile.TemporaryDirectory() as directory:

            destination = (
                Path(directory) / "threat_report.json"
            )

            result = export_report(history, destination)

            self.assertEqual(result, destination)

            with destination.open(
                "r",
                encoding="utf-8"
            ) as file:
                report = json.load(file)

            expected_report = generate_report(history)

            self.assertEqual(report["report_version"], "1.1")

            self.assertEqual(
                report["summary"],
                expected_report["summary"]
            )

            self.assertEqual(
                report["threat_summary"],
                expected_report["threat_summary"]
            )

            self.assertEqual(
                report["scans"],
                expected_report["scans"]
            )

            self.assertEqual(
                len(report["scans"]),
                report["threat_summary"]["total_scans"]
            )

        self.assertEqual(history, original_history)


if __name__ == "__main__":
    unittest.main()