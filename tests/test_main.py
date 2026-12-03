"""
Sentinel Security - Main Application Tests
Version: 0.6.0

Automated tests for menu navigation, file scanning,
URL scanning, VirusTotal permission, scan history,
error handling, and application termination.
"""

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
            output = self.run_application(["4", "NO", "5"])

        mock_clear.assert_not_called()
        self.assertIn("History deletion canceled", output)

    def test_clear_history_confirmed(self):
        """Typing YES must trigger history deletion."""

        with patch(
            "main.clear_scan_history",
            return_value=True
        ) as mock_clear:
            output = self.run_application(["4", "YES", "5"])

        mock_clear.assert_called_once()
        self.assertIn("Scan history cleared", output)

    def test_clear_history_failure(self):
        """Handle history deletion failures gracefully."""

        with patch(
            "main.clear_scan_history",
            return_value=False
        ) as mock_clear:
            output = self.run_application(["4", "YES", "5"])

        mock_clear.assert_called_once()
        self.assertIn("Could not clear scan history", output)

    def test_invalid_menu_selection(self):
        """Reject invalid menu selections."""

        output = self.run_application(["9", "5"])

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
                self.run_application(["1", "back", "5"])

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
                        "1", str(path), "5"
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
                        "1", str(path), "5"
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
                    self.run_application(["2", "back", "5"])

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
                        self.run_application(["2", url, "5"])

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
                    "5"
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
                    "5"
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
                    "5"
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
                    "5"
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
            output = self.run_application(["3", "5"])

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
                    "5"
                ])

        mock_lookup.assert_not_called()
        self.assertIn("Could not save history", output)
        self.assertIn("Exiting Sentinel Security", output)


if __name__ == "__main__":
    unittest.main()