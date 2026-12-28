"""
Sentinel Security - Directory Scanning Engine
Version: 0.7.0

Discovers regular files within specified directories
for local security analysis.

Supports optional recursive discovery, symbolic link
and junction exclusion, and filesystem error tracking.
"""

import stat
import time
from pathlib import Path

from core.scanner import analyze_file, load_threat_database


def discover_files(
    directory_path,
    recursive=False,
    return_details=False
):
    """Discover regular files within a directory."""

    if not isinstance(directory_path, (str, Path)):
        raise TypeError(
            "Directory path must be a string or Path."
        )

    if isinstance(directory_path, str) and not directory_path.strip():
        raise ValueError("Directory path cannot be empty.")

    if not isinstance(recursive, bool):
        raise TypeError("Recursive must be a boolean.")

    if not isinstance(return_details, bool):
        raise TypeError("Return details must be a boolean.")

    directory = Path(directory_path)

    if directory.is_symlink() or directory.is_junction():
        raise ValueError(
            "Symbolic links and junctions are not supported."
        )

    directory_info = directory.lstat()

    if not stat.S_ISDIR(directory_info.st_mode):
        raise NotADirectoryError(
            "The specified path is not a directory."
        )

    discovered_files = []
    skipped_paths = []
    errors = []

    pending_directories = [directory]

    while pending_directories:
        current_directory = pending_directories.pop()

        try:
            entries = list(current_directory.iterdir())

        except OSError as error:
            # Root directory failures must reach the caller.
            if current_directory == directory:
                raise

            errors.append({
                "path": str(current_directory),
                "error": type(error).__name__,
                "message": str(error)
            })
            continue

        for entry in entries:
            try:
                if entry.is_symlink() or entry.is_junction():
                    skipped_paths.append({
                        "path": str(entry),
                        "reason": "Symbolic link or junction"
                    })
                    continue

                entry_info = entry.lstat()

                if stat.S_ISREG(entry_info.st_mode):
                    discovered_files.append(entry)

                elif stat.S_ISDIR(entry_info.st_mode):
                    if recursive:
                        pending_directories.append(entry)

                elif stat.S_ISLNK(entry_info.st_mode):
                    skipped_paths.append({
                        "path": str(entry),
                        "reason": "Symbolic link"
                    })

                else:
                    skipped_paths.append({
                        "path": str(entry),
                        "reason": "Unsupported file type"
                    })

            except OSError as error:
                errors.append({
                    "path": str(entry),
                    "error": type(error).__name__,
                    "message": str(error)
                })

    discovered_files.sort(
        key=lambda path: (
            str(path).casefold(),
            str(path)
        )
    )

    if return_details:
        return {
            "directory": str(directory),
            "recursive": recursive,
            "files": discovered_files,
            "total_files": len(discovered_files),
            "skipped": skipped_paths,
            "total_skipped": len(skipped_paths),
            "errors": errors,
            "total_errors": len(errors)
        }

    return discovered_files

def scan_directory(directory_path, recursive=False):
    """Scan eligible files within a directory for known threats."""

    start_time = time.perf_counter()

    discovery = discover_files(
        directory_path,
        recursive=recursive,
        return_details=True
    )

    # Load and validate the database once per directory scan.
    database = load_threat_database()

    results = []
    threats = []
    scan_errors = []

    total_bytes = 0

    for file_path in discovery["files"]:
        try:
            result = analyze_file(file_path, database)

        except (OSError, ValueError) as error:
            scan_errors.append({
                "path": str(file_path),
                "error": type(error).__name__,
                "message": str(error)
            })
            continue

        results.append(result)
        total_bytes += result["file_size"]

        if result["threat"] is not None:
            threats.append(result)

    duration = time.perf_counter() - start_time

    total_scanned = len(results)
    total_threats = len(threats)
    total_failed = len(scan_errors)

    total_errors = (
        discovery["total_errors"] + total_failed
    )

    # Determine the overall directory scan status.
    if total_threats > 0:
        status = "THREATS DETECTED"

    elif total_errors > 0:
        status = "SCAN INCOMPLETE"

    elif discovery["total_skipped"] > 0:
        status = "SCAN COMPLETED WITH EXCLUSIONS"

    elif total_scanned == 0:
        status = "NO FILES FOUND"

    else:
        status = "No known threats detected"

    return {
        "directory": discovery["directory"],
        "recursive": recursive,
        "status": status,
        "scan_complete": (
            total_errors == 0
            and discovery["total_skipped"] == 0
        ),
        "summary": {
            "total_discovered": discovery["total_files"],
            "total_scanned": total_scanned,
            "total_threats": total_threats,
            "total_no_known_threats": (
                total_scanned - total_threats
            ),
            "total_failed": total_failed,
            "total_skipped": discovery["total_skipped"],
            "total_discovery_errors": discovery["total_errors"],
            "total_errors": total_errors,
            "total_bytes_scanned": total_bytes,
            "duration_seconds": round(duration, 6)
        },
        "results": results,
        "threats": threats,
        "skipped": discovery["skipped"],
        "discovery_errors": discovery["errors"],
        "scan_errors": scan_errors
    }
