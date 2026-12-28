"""
Sentinel Security - Threat Summary Integration Tests
Version: 0.7.0 (Development)

Automated tests for threat summary output, menu navigation,
defensive error handling, read-only behavior, and JSON
report consistency.
"""

import json
import tempfile
import unittest

from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from main import main


class TestMainThreatSummary(unittest.TestCase):

    def run_application(self, inputs):
        """Run Sentinel with simulated user input."""

        output = StringIO()

        with patch("builtins.input", side_effect=inputs):
            with redirect_stdout(output):
                main()

        return output.getvalue()

    def make_record(self, scan_type, status):
        """Create fictional scan history records."""

        return {
            "timestamp": "2026-12-11T12:00:00-05:00",
            "scan_type": scan_type,
            "target": (
                "sentinel_test.txt"
                if scan_type == "file"
                else "https://example.com"
            ),
            "status": status
        }

    def sample_history(self):
        """Create history with different threat classifications."""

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
                "No suspicious URL indicators detected"
                " | VirusTotal: invalid statistics"
            )
        ]

    def test_threat_summary_display(self):
        """Display correct classification and lookup totals."""

        history = self.sample_history()

        with patch(
            "main.get_scan_history_strict",
            return_value=history
        ) as mock_read:

            output = self.run_application(["6", "7"])

        mock_read.assert_called_once_with()

        expected_lines = (
            "6. View Threat Summary",
            "7. Exit Sentinel",
            "===== SENTINEL THREAT SUMMARY =====",
            "Total scans: 6",
            "File scans: 2",
            "URL scans: 4",
            "Known threats: 1",
            "Malicious reputation: 1",
            "Review recommended: 1",
            "No indicators detected: 1",
            "Inconclusive results: 2",
            "Completed lookups: 1",
            "Failed lookups: 2",
            "Unrecognized results: 1",
            "----- SECURITY NOTICE -----",
            "This summary is based on previously "
            "recorded scan results.",
            "No detected indicators does not guarantee "
            "that a file or URL is safe.",
            "Exiting Sentinel Security. Stay safe!"
        )

        for line in expected_lines:
            with self.subTest(line=line):
                self.assertIn(line, output.splitlines())

        self.assertNotIn("[ERROR]", output)

    def test_threat_summary_empty_history(self):
        """Handle empty history without misleading findings."""

        with patch(
            "main.get_scan_history_strict",
            return_value=[]
        ) as mock_read:

            output = self.run_application(["6", "7"])

        mock_read.assert_called_once_with()

        self.assertIn(
            "No scan history available to analyze",
            output
        )

        self.assertNotIn(
            "----- THREAT CLASSIFICATIONS -----",
            output
        )

        self.assertNotIn("[ERROR]", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_threat_summary_history_read_failure(self):
        """Handle history access failures gracefully."""

        for error in (
            ValueError("Scan history could not be read."),
            OSError("Access denied")
        ):
            with self.subTest(error=error):

                with patch(
                    "main.get_scan_history_strict",
                    side_effect=error
                ):

                    output = self.run_application([
                        "6", "7"
                    ])

                self.assertIn(
                    "[ERROR] Threat summary generation failed",
                    output
                )

                self.assertIn(str(error), output)

                self.assertNotIn(
                    "----- THREAT CLASSIFICATIONS -----",
                    output
                )

                self.assertIn(
                    "Exiting Sentinel Security",
                    output
                )

    def test_threat_summary_invalid_history(self):
        """Reject malformed history without partial summaries."""

        invalid_histories = (
            None,
            {},
            [None],
            [{}],
            [
                {
                    "timestamp": "2026-12-11T12:00:00-05:00",
                    "scan_type": "unsupported",
                    "target": "test.txt",
                    "status": "Unknown result"
                }
            ]
        )

        for history in invalid_histories:
            with self.subTest(history=history):

                with patch(
                    "main.get_scan_history_strict",
                    return_value=history
                ):

                    output = self.run_application([
                        "6", "7"
                    ])

                self.assertIn(
                    "[ERROR] Threat summary generation failed",
                    output
                )

                self.assertNotIn(
                    "----- THREAT CLASSIFICATIONS -----",
                    output
                )

                self.assertIn(
                    "Exiting Sentinel Security",
                    output
                )

    def test_threat_summary_read_only(self):
        """Ensure repeated summaries do not modify or rescan data."""

        history = self.sample_history()
        original_history = deepcopy(history)

        with (
            patch(
                "main.get_scan_history_strict",
                return_value=history
            ) as mock_read,
            patch("main.save_scan") as mock_save,
            patch("main.clear_scan_history") as mock_clear,
            patch("main.export_report") as mock_export,
            patch("main.scan_file") as mock_file_scan,
            patch("main.scan_url") as mock_url_scan,
            patch("main.check_url_reputation") as mock_lookup
        ):

            output = self.run_application([
                "6", "6", "7"
            ])

        self.assertEqual(mock_read.call_count, 2)

        mock_save.assert_not_called()
        mock_clear.assert_not_called()
        mock_export.assert_not_called()
        mock_file_scan.assert_not_called()
        mock_url_scan.assert_not_called()
        mock_lookup.assert_not_called()

        self.assertEqual(history, original_history)

        self.assertEqual(
            output.count(
                "===== SENTINEL THREAT SUMMARY ====="
            ),
            2
        )

        self.assertEqual(
            output.splitlines().count("Total scans: 6"),
            2
        )

        self.assertNotIn("[ERROR]", output)

    def test_threat_summary_matches_exported_report(self):
        """Ensure displayed totals match exported JSON reports."""

        history = self.sample_history()
        original_history = deepcopy(history)

        with tempfile.TemporaryDirectory() as directory:

            reports_directory = (
                Path(directory) / "reports"
            )

            with (
                patch(
                    "main.get_scan_history_strict",
                    return_value=history
                ) as mock_read,
                patch(
                    "core.reporting.REPORTS_DIRECTORY",
                    reports_directory
                ),
                patch("main.check_url_reputation") as mock_lookup,
                patch("main.save_scan") as mock_save,
                patch("main.clear_scan_history") as mock_clear
            ):

                output = self.run_application([
                    "6", "5", "y", "7"
                ])

            mock_lookup.assert_not_called()
            mock_save.assert_not_called()
            mock_clear.assert_not_called()

            self.assertEqual(mock_read.call_count, 2)

            reports = list(
                reports_directory.glob("*.json")
            )

            self.assertEqual(len(reports), 1)

            report = json.loads(
                reports[0].read_text(encoding="utf-8")
            )

            self.assertEqual(
                report["report_version"],
                "1.1"
            )

            scan_summary = report["summary"]
            threat_summary = report["threat_summary"]

            expected_totals = {
                "Total scans": scan_summary["total_scans"],
                "File scans": scan_summary["file_scans"],
                "URL scans": scan_summary["url_scans"],
                "Known threats": threat_summary["known_threat"],
                "Malicious reputation": threat_summary[
                    "malicious_reputation"
                ],
                "Review recommended": threat_summary[
                    "review_recommended"
                ],
                "No indicators detected": threat_summary[
                    "no_indicators_detected"
                ],
                "Inconclusive results": threat_summary[
                    "inconclusive"
                ],
                "Completed lookups": threat_summary[
                    "completed_reputation_lookups"
                ],
                "Failed lookups": threat_summary[
                    "failed_reputation_lookups"
                ],
                "Unrecognized results": threat_summary[
                    "unrecognized_reputation_results"
                ]
            }

            for label, count in expected_totals.items():

                with self.subTest(label=label):

                    self.assertIn(
                        f"{label}: {count}",
                        output.splitlines()
                    )

            self.assertIn(
                "Scan report exported",
                output
            )

            self.assertNotIn("[ERROR]", output)

        self.assertEqual(history, original_history)


if __name__ == "__main__":
    unittest.main()