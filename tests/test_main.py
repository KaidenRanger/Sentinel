"""
Sentinel Security - Main Application Tests
Version: 0.7.0 (Development)

Automated tests for menu navigation, file scanning,
URL scanning, VirusTotal permission, scan history,
error handling, report export, and application termination.
"""

import json
import unittest
import tempfile
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from main import main


class TestMainMenu(unittest.TestCase):

    def run_application(self, inputs):
        """Run Sentinel with simulated user input."""

        output = StringIO()

        with patch("builtins.input", side_effect=inputs):
            with redirect_stdout(output):
                main()

        return output.getvalue()

    def test_clear_history_cancelled(self):
        """Canceling deletion must preserve scan history."""

        with patch("main.clear_scan_history") as mock_clear:
            output = self.run_application(["4", "NO", "7"])

        mock_clear.assert_not_called()
        self.assertIn("History deletion canceled", output)

    def test_clear_history_confirmed(self):
        """Typing YES must trigger history deletion."""

        with patch(
            "main.clear_scan_history",
            return_value=True
        ) as mock_clear:
            output = self.run_application(["4", "YES", "7"])

        mock_clear.assert_called_once()
        self.assertIn("Scan history cleared", output)

    def test_clear_history_failure(self):
        """Handle history deletion failures gracefully."""

        with patch(
            "main.clear_scan_history",
            return_value=False
        ) as mock_clear:
            output = self.run_application(["4", "YES", "7"])

        mock_clear.assert_called_once()
        self.assertIn("Could not clear scan history", output)

    def test_invalid_menu_selection(self):
        """Reject invalid menu selections."""

        output = self.run_application(["9", "7"])

        self.assertIn("Invalid selection", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_keyboard_interrupt(self):
        """Handle Ctrl+C without an unhandled traceback."""

        output = self.run_application([KeyboardInterrupt()])

        self.assertIn("Sentinel session interrupted", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_end_of_input(self):
        """Handle end-of-input gracefully."""

        output = self.run_application([EOFError()])

        self.assertIn("Sentinel session interrupted", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_file_scan_back(self):
        """Return to the menu without scanning a file."""

        with patch("main.scan_file") as mock_scan:
            with patch("main.save_scan") as mock_save:
                self.run_application(["1", "back", "7"])

        mock_scan.assert_not_called()
        mock_save.assert_not_called()

    def test_file_scan_success(self):
        """Record successfully completed file scans."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.txt"
            path.write_bytes(b"Sentinel Security")

            fake_result = {
                "file_path": str(path),
                "status": "No known threats detected"
            }

            with patch(
                "main.scan_file",
                return_value=fake_result
            ) as mock_scan:
                with patch("main.save_scan") as mock_save:
                    output = self.run_application([
                        "1", str(path), "7"
                    ])

            mock_scan.assert_called_once_with(str(path))

            mock_save.assert_called_once_with(
                "file",
                str(path),
                "No known threats detected"
            )

        self.assertIn("Scan saved to history", output)

    def test_file_scan_failure(self):
        """Handle file scan failures without recording results."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.txt"
            path.write_bytes(b"Sentinel Security")

            with patch(
                "main.scan_file",
                side_effect=OSError("File unavailable")
            ):
                with patch("main.save_scan") as mock_save:
                    output = self.run_application([
                        "1", str(path), "7"
                    ])

        mock_save.assert_not_called()
        self.assertIn("File scan failed", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_url_scan_back(self):
        """Return to the menu without scanning a URL."""

        with patch("main.scan_url") as mock_scan:
            with patch(
                "main.check_url_reputation"
            ) as mock_lookup:
                with patch("main.save_scan") as mock_save:
                    self.run_application(["2", "back", "7"])

        mock_scan.assert_not_called()
        mock_lookup.assert_not_called()
        mock_save.assert_not_called()

    def test_invalid_url_blocks_lookup(self):
        """Prevent external lookups for invalid URLs."""

        with patch(
            "main.check_url_reputation"
        ) as mock_lookup:
            with patch("main.save_scan") as mock_save:

                for url in (
                    "not-a-url",
                    "\thttps://example.com",
                    "https://example.com\n"
                ):
                    with self.subTest(url=repr(url)):
                        self.run_application(["2", url, "7"])

        mock_lookup.assert_not_called()
        mock_save.assert_not_called()

    def test_virustotal_permission_declined(self):
        """Prevent external lookups without affirmative consent."""

        with patch(
            "main.check_url_reputation"
        ) as mock_lookup:
            with patch("main.save_scan") as mock_save:
                output = self.run_application([
                    "2",
                    "https://example.com",
                    "n",
                    "7"
                ])

        mock_lookup.assert_not_called()

        mock_save.assert_called_once_with(
            "url",
            "https://example.com",
            "No suspicious URL indicators detected"
        )

        self.assertIn("VirusTotal lookup skipped", output)
        self.assertIn("[PRIVACY]", output)

    def test_virustotal_permission_accepted(self):
        """Retrieve and record reputation results after consent."""

        fake_report = {
            "status": "success",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 65,
            "undetected": 4
        }

        with patch(
            "main.check_url_reputation",
            return_value=fake_report
        ) as mock_lookup:
            with patch("main.save_scan") as mock_save:
                output = self.run_application([
                    "2",
                    "https://example.com",
                    "yes",
                    "7"
                ])

        mock_lookup.assert_called_once_with(
            "https://example.com"
        )

        mock_save.assert_called_once_with(
            "url",
            "https://example.com",
            "No suspicious URL indicators detected"
            " | VirusTotal: malicious=0, suspicious=0, "
            "harmless=65, undetected=4"
        )

        self.assertIn("[PRIVACY]", output)
        self.assertIn("VIRUSTOTAL REPORT", output)
        self.assertIn("do not guarantee", output)

    def test_virustotal_error_result(self):
        """Preserve local results when a lookup returns an error."""

        fake_report = {
            "status": "error",
            "message": "VirusTotal API key not configured."
        }

        with patch(
            "main.check_url_reputation",
            return_value=fake_report
        ):
            with patch("main.save_scan") as mock_save:
                output = self.run_application([
                    "2",
                    "https://example.com",
                    "y",
                    "7"
                ])

        mock_save.assert_called_once_with(
            "url",
            "https://example.com",
            "No suspicious URL indicators detected"
            " | VirusTotal lookup: error"
        )

        self.assertIn("API key not configured", output)

    def test_virustotal_exception(self):
        """Handle unexpected network failures gracefully."""

        with patch(
            "main.check_url_reputation",
            side_effect=OSError("Network unavailable")
        ):
            with patch("main.save_scan") as mock_save:
                output = self.run_application([
                    "2",
                    "https://example.com",
                    "y",
                    "7"
                ])

        mock_save.assert_called_once_with(
            "url",
            "https://example.com",
            "No suspicious URL indicators detected"
            " | VirusTotal lookup: error"
        )

        self.assertIn("VirusTotal lookup failed", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_malformed_history_records(self):
        """Skip invalid records while displaying valid history."""

        fake_history = [
            None,
            {"timestamp": "Incomplete record"},
            {
                "timestamp": "2026-12-03T09:00:00-05:00",
                "scan_type": "url",
                "target": "https://example.com",
                "status": "No suspicious indicators"
            }
        ]

        with patch(
            "main.get_scan_history",
            return_value=fake_history
        ):
            output = self.run_application(["3", "7"])

        self.assertIn("Skipping invalid scan record #1", output)
        self.assertIn("Skipping invalid scan record #2", output)
        self.assertIn("Scan #3", output)
        self.assertIn("https://example.com", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_history_save_failure(self):
        """Keep Sentinel running when history cannot be saved."""

        with patch(
            "main.save_scan",
            side_effect=OSError("History unavailable")
        ):
            with patch(
                "main.check_url_reputation"
            ) as mock_lookup:
                output = self.run_application([
                    "2",
                    "https://example.com",
                    "n",
                    "7"
                ])

        mock_lookup.assert_not_called()
        self.assertIn("Could not save history", output)
        self.assertIn("Exiting Sentinel Security", output)

    def sample_export_history(self):
        """Return fictional history for report integration tests."""

        return [
            {
                "timestamp": "2026-12-09T13:00:00-05:00",
                "scan_type": "url",
                "target": "https://example.com/login?token=demo-token",
                "status": "No suspicious URL indicators detected"
            }
        ]

    def test_exit_menu_option(self):
        """Option 7 exits without reading history or exporting."""

        with patch("main.get_scan_history_strict") as mock_read:
            with patch("main.export_report") as mock_export:
                output = self.run_application(["7"])

        mock_read.assert_not_called()
        mock_export.assert_not_called()
        self.assertIn("Exiting Sentinel Security", output)
        self.assertIn("5. Export Scan Report", output)
        self.assertIn("6. View Threat Summary", output)
        self.assertIn("7. Exit Sentinel", output)

    def test_report_export_confirmed(self):
        """Export real JSON to a temporary directory after consent."""

        for confirmation in ("y", " YES "):
            with self.subTest(confirmation=confirmation):
                history = self.sample_export_history()

                with tempfile.TemporaryDirectory() as directory:
                    reports = Path(directory) / "reports"

                    with patch(
                        "main.get_scan_history_strict",
                        return_value=history
                    ) as mock_read:
                        with patch(
                            "core.reporting.REPORTS_DIRECTORY",
                            reports
                        ):
                            with patch("main.save_scan") as mock_save:
                                with patch("main.clear_scan_history") as mock_clear:
                                    with patch("main.check_url_reputation") as mock_lookup:
                                        output = self.run_application([
                                            "5", confirmation, "7"
                                        ])

                    mock_read.assert_called_once_with()
                    mock_save.assert_not_called()
                    mock_clear.assert_not_called()
                    mock_lookup.assert_not_called()

                    files = list(reports.glob("*.json"))
                    self.assertEqual(len(files), 1)

                    report = json.loads(
                        files[0].read_text(encoding="utf-8")
                    )

                    self.assertEqual(report["summary"], {
                        "total_scans": 1,
                        "file_scans": 0,
                        "url_scans": 1
                    })

                    self.assertEqual(
                        report["scans"][0]["target"],
                        "https://example.com/login"
                    )

                    self.assertEqual(
                        history, self.sample_export_history()
                    )

                    self.assertIn(str(files[0]), output)

                self.assertIn("[PRIVACY]", output)
                self.assertIn("unencrypted JSON", output)
                self.assertIn("Scan report exported", output)
                self.assertIn("Total records exported: 1", output)
                self.assertIn("Exiting Sentinel Security", output)

    def test_report_export_cancelled(self):
        """Do not export without affirmative consent."""

        for confirmation in ("n", "", "back", "maybe"):
            with self.subTest(confirmation=confirmation):
                with patch(
                    "main.get_scan_history_strict",
                    return_value=self.sample_export_history()
                ):
                    with patch("main.export_report") as mock_export:
                        output = self.run_application([
                            "5", confirmation, "7"
                        ])

                mock_export.assert_not_called()
                self.assertIn("Report export canceled", output)
                self.assertNotIn("[SUCCESS]", output)
                self.assertIn("Exiting Sentinel Security", output)

    def test_report_export_empty_history(self):
        """Skip exporting when no scan records exist."""

        with patch(
            "main.get_scan_history_strict", return_value=[]
        ):
            with patch("main.export_report") as mock_export:
                output = self.run_application(["5", "7"])

        mock_export.assert_not_called()
        self.assertIn("No scan history available to export", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_report_export_history_read_failure(self):
        """Block exports when history cannot be read."""

        for error in (
            ValueError("Scan history could not be read."),
            OSError("Access denied")
        ):
            with self.subTest(error=error):
                with patch(
                    "main.get_scan_history_strict", side_effect=error
                ):
                    with patch("main.export_report") as mock_export:
                        output = self.run_application(["5", "7"])

                mock_export.assert_not_called()
                self.assertIn("Report export failed", output)
                self.assertNotIn("[SUCCESS]", output)
                self.assertIn("Exiting Sentinel Security", output)

    def test_report_export_invalid_record(self):
        """Reject malformed records without creating a report."""

        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory) / "reports"

            with patch(
                "main.get_scan_history_strict", return_value=[None]
            ):
                with patch("core.reporting.REPORTS_DIRECTORY", reports):
                    output = self.run_application(["5", "y", "7"])

            self.assertFalse(reports.exists())

        self.assertIn("Report export failed", output)
        self.assertIn("Invalid scan record format", output)
        self.assertNotIn("[SUCCESS]", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_report_export_existing_file(self):
        """Display the overwrite protection error and return to menu."""

        with patch(
            "main.get_scan_history_strict",
            return_value=self.sample_export_history()
        ):
            with patch(
                "main.export_report", side_effect=FileExistsError
            ) as mock_export:
                output = self.run_application(["5", "y", "7"])

        mock_export.assert_called_once_with(self.sample_export_history())
        self.assertIn("No existing report was overwritten", output)
        self.assertNotIn("[SUCCESS]", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_report_export_write_failure(self):
        """Handle report write errors without terminating Sentinel."""

        with patch(
            "main.get_scan_history_strict",
            return_value=self.sample_export_history()
        ):
            with patch(
                "main.export_report", side_effect=OSError("Disk unavailable")
            ) as mock_export:
                output = self.run_application(["5", "y", "7"])

        mock_export.assert_called_once_with(self.sample_export_history())
        self.assertIn("Report export failed: Disk unavailable", output)
        self.assertNotIn("[SUCCESS]", output)
        self.assertIn("Exiting Sentinel Security", output)

    def test_report_export_confirmation_interrupted(self):
        """Never export if the confirmation prompt is interrupted."""

        for error in (KeyboardInterrupt(), EOFError()):
            with self.subTest(error=error):
                with patch(
                    "main.get_scan_history_strict",
                    return_value=self.sample_export_history()
                ):
                    with patch("main.export_report") as mock_export:
                        output = self.run_application(["5", error])

                mock_export.assert_not_called()
                self.assertIn("Sentinel session interrupted", output)
                self.assertIn("Exiting Sentinel Security", output)


if __name__ == "__main__":
    unittest.main()