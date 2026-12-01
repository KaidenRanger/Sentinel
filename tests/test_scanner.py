"""
Sentinel Security - File Scanner Tests
Version: 0.6.0

Automated tests for local file hash scanning,
database validation, and file consistency.
"""

import unittest
import json
import hashlib
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, mock_open

from core.scanner import (
    check_malware_hash,
    calculate_sha256,
    calculate_file_snapshot,
    scan_file
)


class TestSentinelScanner(unittest.TestCase):

    def assert_invalid_database(self, data):
        """Verify that invalid threat databases are rejected."""

        with patch(
            "builtins.open",
            mock_open(read_data=json.dumps(data))
        ):
            with self.assertRaises(ValueError):
                check_malware_hash("a" * 64)

    def test_known_threat(self):
        """Check that known malicious hashes are detected."""

        fake_database = json.dumps({
            "malicious_hashes": {
                "a" * 64: "TEST_THREAT"
            }
        })

        with patch(
            "builtins.open",
            mock_open(read_data=fake_database)
        ):
            result = check_malware_hash("a" * 64)

        self.assertEqual(result, "TEST_THREAT")

    def test_unknown_hash(self):
        """Check that unknown hashes are not flagged."""

        fake_database = json.dumps({
            "malicious_hashes": {
                "a" * 64: "TEST_THREAT"
            }
        })

        with patch(
            "builtins.open",
            mock_open(read_data=fake_database)
        ):
            result = check_malware_hash("b" * 64)

        self.assertIsNone(result)

    def test_invalid_database_structure(self):
        """Reject databases that are not dictionaries."""

        self.assert_invalid_database([])

    def test_missing_malicious_hashes(self):
        """Reject databases missing the malicious hashes field."""

        self.assert_invalid_database({})

    def test_invalid_malicious_hashes_structure(self):
        """Reject invalid malicious hashes structures."""

        self.assert_invalid_database({
            "malicious_hashes": []
        })

    def test_invalid_stored_hash(self):
        """Reject invalid SHA-256 hashes."""

        self.assert_invalid_database({
            "malicious_hashes": {
                "abc123": "TEST_THREAT"
            }
        })

    def test_empty_threat_name(self):
        """Reject empty or whitespace-only threat names."""

        self.assert_invalid_database({
            "malicious_hashes": {
                "a" * 64: "   "
            }
        })

    def test_invalid_threat_name_type(self):
        """Reject non-string threat names."""

        self.assert_invalid_database({
            "malicious_hashes": {
                "a" * 64: 123
            }
        })

    def test_duplicate_normalized_hash(self):
        """Reject duplicate hashes with different capitalization."""

        self.assert_invalid_database({
            "malicious_hashes": {
                "a" * 64: "THREAT_ONE",
                "A" * 64: "THREAT_TWO"
            }
        })

    def test_uppercase_hash_normalization(self):
        """Verify uppercase hashes are normalized."""

        fake_database = json.dumps({
            "malicious_hashes": {
                "A" * 64: "TEST_THREAT"
            }
        })

        with patch(
            "builtins.open",
            mock_open(read_data=fake_database)
        ):
            result = check_malware_hash("a" * 64)

        self.assertEqual(result, "TEST_THREAT")

    def test_sha256_known_content(self):
        """Verify SHA-256 against a known expected hash."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.txt"
            path.write_bytes(b"abc")

            result = calculate_sha256(path)

        self.assertEqual(
            result,
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad"
        )

    def test_sha256_empty_file(self):
        """Verify that empty files are hashed correctly."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.txt"
            path.write_bytes(b"")

            result = calculate_sha256(path)

        self.assertEqual(
            result,
            "e3b0c44298fc1c149afbf4c8996fb924"
            "27ae41e4649b934ca495991b7852b855"
        )

    def test_sha256_multiple_chunks(self):
        """Verify hashing across multiple read chunks."""

        content = b"Sentinel Security" * 10000

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.txt"
            path.write_bytes(content)

            result = calculate_sha256(path)

        expected = hashlib.sha256(content).hexdigest()

        self.assertEqual(result, expected)

    def test_malformed_database_json(self):
        """Reject corrupted JSON database contents."""

        with patch(
            "builtins.open",
            mock_open(read_data="{invalid json")
        ):
            with self.assertRaises(ValueError):
                check_malware_hash("a" * 64)

    def test_database_read_failure(self):
        """Verify database read failures propagate."""

        with patch(
            "builtins.open",
            side_effect=OSError("Database unavailable")
        ):
            with self.assertRaises(OSError):
                check_malware_hash("a" * 64)

    def test_file_snapshot(self):
        """Verify that a snapshot returns the correct hash and size."""

        content = b"Sentinel Security"

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.txt"
            path.write_bytes(content)

            file_hash, file_size = calculate_file_snapshot(path)

        self.assertEqual(
            file_hash,
            hashlib.sha256(content).hexdigest()
        )
        self.assertEqual(file_size, len(content))

    def test_file_changed_during_scan(self):
        """Reject files whose metadata changes during hashing."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "changed.txt"
            path.write_bytes(b"Sentinel Security")

            original = path.stat()

            changed = SimpleNamespace(
                st_dev=original.st_dev,
                st_ino=original.st_ino,
                st_size=original.st_size + 1,
                st_mtime_ns=original.st_mtime_ns + 1,
                st_ctime_ns=original.st_ctime_ns
            )

            with patch(
                "core.scanner.os.fstat",
                side_effect=[original, changed]
            ):
                with self.assertRaisesRegex(
                    ValueError,
                    "File changed during scanning"
                ):
                    calculate_file_snapshot(path)

    def test_file_replacement_detected(self):
        """Reject a mismatch between the open file and its path."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "replaced.txt"
            path.write_bytes(b"Sentinel Security")

            original = path.stat()

            different_file = SimpleNamespace(
                st_dev=original.st_dev,
                st_ino=original.st_ino + 1,
                st_size=original.st_size,
                st_mtime_ns=original.st_mtime_ns,
                st_ctime_ns=original.st_ctime_ns
            )

            with patch(
                "core.scanner.os.fstat",
                return_value=different_file
            ):
                with self.assertRaisesRegex(
                    ValueError,
                    "File changed during scanning"
                ):
                    calculate_file_snapshot(path)

    def test_scan_file_known_threat(self):
        """Verify scan results for a known threat."""

        content = b"Sentinel test content"

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "threat.txt"
            path.write_bytes(content)

            with patch(
                "core.scanner.check_malware_hash",
                return_value="TEST_THREAT"
            ):
                result = scan_file(path)

            self.assertEqual(result["file_name"], "threat.txt")
            self.assertEqual(result["file_path"], str(path))
            self.assertEqual(
                result["sha256"],
                hashlib.sha256(content).hexdigest()
            )
            self.assertEqual(result["threat"], "TEST_THREAT")
            self.assertEqual(
                result["status"],
                "THREAT DETECTED (TEST_THREAT)"
            )

    def test_scan_file_unknown_hash(self):
        """Verify scan results for an unknown hash."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unknown.txt"
            path.write_bytes(b"Unknown test content")

            with patch(
                "core.scanner.check_malware_hash",
                return_value=None
            ):
                result = scan_file(path)

        self.assertIsNone(result["threat"])
        self.assertEqual(
            result["status"],
            "No known threats detected"
        )

    def test_scan_file_missing(self):
        """Verify that nonexistent files are rejected."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.txt"

            result = scan_file(path)

        self.assertIsNone(result)

    def test_scan_file_database_failure(self):
        """Prevent misleading results when the database fails."""

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.txt"
            path.write_bytes(b"Sentinel Security")

            with patch(
                "core.scanner.check_malware_hash",
                side_effect=ValueError("Invalid threat database")
            ):
                with self.assertRaisesRegex(
                    ValueError,
                    "Invalid threat database"
                ):
                     scan_file(path)


if __name__ == "__main__":
    unittest.main()