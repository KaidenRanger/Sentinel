"""
Sentinel Security - Directory Scanning Engine
Version: 0.7.0

Discovers regular files within specified directories
for local security analysis.

Supports optional recursive discovery, symbolic link
and junction exclusion, and filesystem error tracking.
"""

import stat
from pathlib import Path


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