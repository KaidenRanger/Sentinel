"""
Sentinel Security - Strict History Reading Tests
Version: 0.7.0

Verifies reliable history reading before report export.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.scan_history import get_scan_history_strict


class TestStrictHistoryReading(unittest.TestCase):

    def setUp(self):
        """Create an isolated history testing environment."""

        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)

        self.history_file = (
            Path(self.temp_directory.name)
            / "scan_history.json"
        )

        history_patch = patch(
            "core.scan_history.HISTORY_FILE",
            self.history_file
        )

        history_patch.start()
        self.addCleanup(history_patch.stop)

    def test_missing_history(self):
        """Return empty history when no file exists."""

        self.assertEqual(
            get_scan_history_strict(),
            []
        )

    def test_empty_history(self):
        """Accept a valid empty history file."""

        self.history_file.write_text(
            "[]",
            encoding="utf-8"
        )

        self.assertEqual(
            get_scan_history_strict(),
            []
        )

    def test_valid_history(self):
        """Return existing scan records correctly."""

        history = [
            {
                "timestamp": "2026-12-09T13:00:00-05:00",
                "scan_type": "url",
                "target": "https://example.com",
                "status": "No suspicious URL indicators detected"
            }
        ]

        self.history_file.write_text(
            json.dumps(history),
            encoding="utf-8"
        )

        self.assertEqual(
            get_scan_history_strict(),
            history
        )

    def test_corrupted_history(self):
        """Reject corrupted JSON without modifying it."""

        original_content = "{invalid json"

        self.history_file.write_text(
            original_content,
            encoding="utf-8"
        )

        with self.assertRaisesRegex(
            ValueError,
            "Scan history could not be read"
        ):
            get_scan_history_strict()

        self.assertEqual(
            self.history_file.read_text(encoding="utf-8"),
            original_content
        )

    def test_invalid_history_structure(self):
        """Reject history that is not stored as a list."""

        for history in ({}, None, "invalid", 123):
            with self.subTest(history=history):

                self.history_file.write_text(
                    json.dumps(history),
                    encoding="utf-8"
                )

                with self.assertRaisesRegex(
                    ValueError,
                    "Invalid scan history format"
                ):
                    get_scan_history_strict()

    def test_history_permission_failure(self):
        """Reject inaccessible history files."""

        with patch(
            "core.scan_history.Path.open",
            side_effect=PermissionError("Access denied")
        ):
            with self.assertRaisesRegex(
                ValueError,
                "Scan history could not be read"
            ):
                get_scan_history_strict()

    def test_invalid_history_encoding(self):
        """Reject history containing invalid UTF-8 data."""

        self.history_file.write_bytes(
            b"\xff\xfe\xff"
        )

        with self.assertRaisesRegex(
            ValueError,
            "Scan history could not be read"
        ):
            get_scan_history_strict()


if __name__ == "__main__":
    unittest.main()