"""
Sentinel Security - Directory Scanner Tests
Version: 0.7.0

Automated tests for directory discovery, path validation,
file identification, and symbolic link handling.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.directory_scanner import discover_files


class TestDirectoryScanner(unittest.TestCase):
    """Test directory discovery functionality."""

    def setUp(self):
        """Create an isolated temporary directory."""

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.directory = Path(self.temp_dir.name)

    def test_empty_directory(self):
        """Verify that empty directories return an empty list."""

        result = discover_files(self.directory)

        self.assertEqual(result, [])

    def test_single_file(self):
        """Verify discovery of a single file."""

        file = self.directory / "test.txt"
        file.write_text("Sentinel Test", encoding="utf-8")

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_multiple_files(self):
        """Verify discovery of multiple files."""

        files = [
            self.directory / "alpha.txt",
            self.directory / "beta.txt",
            self.directory / "gamma.txt"
        ]

        for file in files:
            file.write_text("Test", encoding="utf-8")

        result = discover_files(self.directory)

        self.assertEqual(result, files)

    def test_alphabetical_order(self):
        """Verify consistent case-insensitive file ordering."""

        filenames = [
            "zebra.txt",
            "Banana.txt",
            "apple.txt"
        ]

        for filename in filenames:
            (self.directory / filename).touch()

        result = discover_files(self.directory)

        self.assertEqual(
            [file.name for file in result],
            ["apple.txt", "Banana.txt", "zebra.txt"]
        )

    def test_subdirectories_excluded(self):
        """Verify that subdirectories are excluded."""

        subdirectory = self.directory / "subfolder"
        subdirectory.mkdir()

        file = self.directory / "example.txt"
        file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_nested_files_excluded(self):
        """Verify that discovery is non-recursive by default."""

        subdirectory = self.directory / "subfolder"
        subdirectory.mkdir()

        nested_file = subdirectory / "nested.txt"
        nested_file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [])

    def test_string_path(self):
        """Verify that string directory paths are accepted."""

        file = self.directory / "example.txt"
        file.touch()

        result = discover_files(str(self.directory))

        self.assertEqual(result, [file])

    def test_path_object(self):
        """Verify that Path objects are accepted."""

        file = self.directory / "example.txt"
        file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_nonexistent_directory(self):
        """Reject directories that do not exist."""

        missing = self.directory / "missing"

        with self.assertRaises(FileNotFoundError):
            discover_files(missing)

    def test_file_instead_of_directory(self):
        """Reject regular files supplied as directories."""

        file = self.directory / "example.txt"
        file.touch()

        with self.assertRaises(NotADirectoryError):
            discover_files(file)

    def test_empty_path(self):
        """Reject empty directory paths."""

        with self.assertRaises(ValueError):
            discover_files("")

    def test_whitespace_path(self):
        """Reject whitespace-only directory paths."""

        with self.assertRaises(ValueError):
            discover_files("   ")

    def test_invalid_path_types(self):
        """Reject unsupported directory path types."""

        for value in (None, 123, True, [], {}):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    discover_files(value)

    def test_hidden_file(self):
        """Verify that dot-prefixed files are discovered."""

        file = self.directory / ".hidden"
        file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_file_without_extension(self):
        """Verify discovery of files without extensions."""

        file = self.directory / "README"
        file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_empty_file(self):
        """Verify discovery of zero-byte files."""

        file = self.directory / "empty.txt"
        file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_unicode_filename(self):
        """Verify support for Unicode filenames."""

        file = self.directory / "résumé.txt"
        file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_filename_with_spaces(self):
        """Verify support for filenames containing spaces."""

        file = self.directory / "Sentinel Test File.txt"
        file.touch()

        result = discover_files(self.directory)

        self.assertEqual(result, [file])

    def test_directory_permission_error(self):
        """Verify that directory access errors propagate."""

        with patch.object(
            Path,
            "iterdir",
            side_effect=PermissionError("Access denied")
        ):
            with self.assertRaises(PermissionError):
                discover_files(self.directory)

    def test_symlink_directory_rejected(self):
        """Reject a symbolic link supplied as the root directory."""

        with patch.object(
            Path,
            "is_symlink",
            return_value=True
        ):
            with self.assertRaises(ValueError):
                discover_files(self.directory)

    def test_junction_directory_rejected(self):
        """Reject a junction supplied as the root directory."""

        with patch.object(
            Path,
            "is_junction",
            return_value=True
        ):
            with self.assertRaises(ValueError):
                discover_files(self.directory)

    def test_symlink_entry_skipped(self):
        """Verify that symbolic link entries are skipped."""

        file = self.directory / "linked.txt"
        file.touch()

        with patch.object(
            Path,
            "is_symlink",
            autospec=True,
            side_effect=lambda path: path == file
        ):
            result = discover_files(self.directory)

        self.assertEqual(result, [])

    def test_junction_entry_skipped(self):
        """Verify that junction entries are skipped."""

        file = self.directory / "junction"
        file.touch()

        with patch.object(
            Path,
            "is_junction",
            autospec=True,
            side_effect=lambda path: path == file
        ):
            result = discover_files(self.directory)

        self.assertEqual(result, [])

    def test_file_contents_preserved(self):
        """Verify that discovery does not modify file contents."""

        file = self.directory / "protected.txt"
        original_content = b"Original Sentinel test data"

        file.write_bytes(original_content)

        discover_files(self.directory)

        self.assertEqual(file.read_bytes(), original_content)

    class TestRecursiveDirectoryScanner(unittest.TestCase):
        """Test recursive directory discovery."""

    def setUp(self):
        """Create an isolated temporary directory."""

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.directory = Path(self.temp_dir.name)

    def test_recursive_single_subdirectory(self):
        """Discover files inside a subdirectory."""

        subfolder = self.directory / "subfolder"
        subfolder.mkdir()

        file = subfolder / "example.txt"
        file.touch()

        result = discover_files(
            self.directory,
            recursive=True
        )

        self.assertEqual(result, [file])

    def test_recursive_multiple_levels(self):
        """Discover files across multiple directory levels."""

        nested = self.directory / "one" / "two" / "three"
        nested.mkdir(parents=True)

        file = nested / "deep.txt"
        file.touch()

        result = discover_files(
            self.directory,
            recursive=True
        )

        self.assertEqual(result, [file])

    def test_recursive_multiple_subdirectories(self):
        """Discover files across separate subdirectories."""

        files = []

        for name in ("alpha", "beta", "gamma"):
            folder = self.directory / name
            folder.mkdir()

            file = folder / "test.txt"
            file.touch()

            files.append(file)

        result = discover_files(
            self.directory,
            recursive=True
        )

        self.assertEqual(result, files)

    def test_recursive_root_and_nested_files(self):
        """Discover both root and nested files."""

        root_file = self.directory / "root.txt"
        root_file.touch()

        subfolder = self.directory / "subfolder"
        subfolder.mkdir()

        nested_file = subfolder / "nested.txt"
        nested_file.touch()

        result = discover_files(
            self.directory,
            recursive=True
        )

        self.assertCountEqual(
            result,
            [root_file, nested_file]
        )

    def test_recursive_empty_directories(self):
        """Handle empty nested directories."""

        nested = self.directory / "one" / "two"
        nested.mkdir(parents=True)

        result = discover_files(
            self.directory,
            recursive=True
        )

        self.assertEqual(result, [])

    def test_recursive_duplicate_filenames(self):
        """Preserve identical filenames in different folders."""

        first = self.directory / "first"
        second = self.directory / "second"

        first.mkdir()
        second.mkdir()

        file_one = first / "example.txt"
        file_two = second / "example.txt"

        file_one.touch()
        file_two.touch()

        result = discover_files(
            self.directory,
            recursive=True
        )

        self.assertCountEqual(result, [file_one, file_two])

    def test_recursive_disabled(self):
        """Verify explicit non-recursive discovery."""

        folder = self.directory / "nested"
        folder.mkdir()

        (folder / "example.txt").touch()

        result = discover_files(
            self.directory,
            recursive=False
        )

        self.assertEqual(result, [])

    def test_invalid_recursive_type(self):
        """Reject non-boolean recursive arguments."""

        for value in ("yes", 1, None, [], {}):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    discover_files(
                        self.directory,
                        recursive=value
                    )

    def test_invalid_return_details_type(self):
        """Reject non-boolean return_details arguments."""

        for value in ("yes", 1, None, [], {}):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    discover_files(
                        self.directory,
                        return_details=value
                    )

    def test_detailed_result_structure(self):
        """Verify detailed discovery result fields."""

        result = discover_files(
            self.directory,
            return_details=True
        )

        expected_fields = {
            "directory",
            "recursive",
            "files",
            "total_files",
            "skipped",
            "total_skipped",
            "errors",
            "total_errors"
        }

        self.assertIsInstance(result, dict)
        self.assertEqual(set(result), expected_fields)

    def test_detailed_empty_directory(self):
        """Verify counts for an empty directory."""

        result = discover_files(
            self.directory,
            recursive=True,
            return_details=True
        )

        self.assertEqual(result["total_files"], 0)
        self.assertEqual(result["total_skipped"], 0)
        self.assertEqual(result["total_errors"], 0)
        self.assertEqual(result["files"], [])
        self.assertEqual(result["skipped"], [])
        self.assertEqual(result["errors"], [])

    def test_detailed_file_count(self):
        """Verify the discovered file count."""

        for index in range(10):
            (self.directory / f"file_{index}.txt").touch()

        result = discover_files(
            self.directory,
            return_details=True
        )

        self.assertEqual(result["total_files"], 10)
        self.assertEqual(len(result["files"]), 10)

    def test_detailed_directory_metadata(self):
        """Verify directory and recursive metadata."""

        result = discover_files(
            self.directory,
            recursive=True,
            return_details=True
        )

        self.assertEqual(
            result["directory"],
            str(self.directory)
        )
        self.assertTrue(result["recursive"])

    def test_recursive_permission_failure(self):
        """Continue discovery when a subdirectory is inaccessible."""

        restricted = self.directory / "restricted"
        restricted.mkdir()

        accessible = self.directory / "accessible.txt"
        accessible.touch()

        original_iterdir = Path.iterdir

        def simulated_iterdir(path):
            if path == restricted:
                raise PermissionError("Access denied")

            return original_iterdir(path)

        with patch.object(
            Path,
            "iterdir",
            new=simulated_iterdir
        ):
            result = discover_files(
                self.directory,
                recursive=True,
                return_details=True
            )

        self.assertEqual(result["total_files"], 1)
        self.assertEqual(result["files"], [accessible])
        self.assertEqual(result["total_errors"], 1)
        self.assertEqual(
            result["errors"][0]["error"],
            "PermissionError"
        )
        self.assertEqual(
            result["errors"][0]["path"],
            str(restricted)
        )

    def test_recursive_symlink_skipped(self):
        """Prevent traversal into symbolic link directories."""

        linked = self.directory / "linked"
        linked.mkdir()

        (linked / "hidden.txt").touch()

        with patch.object(
            Path,
            "is_symlink",
            autospec=True,
            side_effect=lambda path: path == linked
        ):
            result = discover_files(
                self.directory,
                recursive=True,
                return_details=True
            )

        self.assertEqual(result["total_files"], 0)
        self.assertEqual(result["total_skipped"], 1)
        self.assertEqual(
            result["skipped"][0]["path"],
            str(linked)
        )

    def test_recursive_junction_skipped(self):
        """Prevent traversal into Windows junctions."""

        junction = self.directory / "junction"
        junction.mkdir()

        (junction / "hidden.txt").touch()

        with patch.object(
            Path,
            "is_junction",
            autospec=True,
            side_effect=lambda path: path == junction
        ):
            result = discover_files(
                self.directory,
                recursive=True,
                return_details=True
            )

        self.assertEqual(result["total_files"], 0)
        self.assertEqual(result["total_skipped"], 1)

    def test_real_symbolic_link_loop(self):
        """Verify that a real symbolic link loop is excluded."""

        folder = self.directory / "folder"
        folder.mkdir()

        file = folder / "example.txt"
        file.touch()

        link = folder / "loop"

        try:
            link.symlink_to(
                self.directory,
                target_is_directory=True
            )
        except (OSError, NotImplementedError):
            self.skipTest(
                "Symbolic link creation is unavailable."
            )

        result = discover_files(
            self.directory,
            recursive=True,
            return_details=True
        )

        self.assertEqual(result["files"], [file])
        self.assertEqual(result["total_files"], 1)
        self.assertEqual(result["total_skipped"], 1)
        self.assertEqual(result["total_errors"], 0)

    def test_recursive_deterministic_order(self):
        """Verify consistent ordering across repeated discovery."""

        for name in ("zebra", "alpha", "Beta"):
            folder = self.directory / name
            folder.mkdir()

            (folder / "example.txt").touch()

        first = discover_files(
            self.directory,
            recursive=True
        )

        second = discover_files(
            self.directory,
            recursive=True
        )

        self.assertEqual(first, second)
        self.assertEqual(len(first), 3)
        self.assertEqual(
            [file.parent.name for file in first],
            ["alpha", "Beta", "zebra"]
        )


if __name__ == "__main__":
    unittest.main()