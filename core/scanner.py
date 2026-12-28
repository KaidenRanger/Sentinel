"""
Sentinel Security - File Scanning Engine
Version: 0.7.0

Calculates SHA-256 file hashes and compares them against
a validated local JSON database of known threat hashes.

Supports standalone file scanning and reusable file
analysis for directory scanning.

This module performs local file analysis and does not
upload files to external services.
"""

import hashlib
import json
import os
import re
from pathlib import Path


def file_signature(info):
    """Return metadata used to detect file changes."""

    signature = (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns
    )

    if os.name != "nt":
        signature += (info.st_ctime_ns,)

    return signature


def calculate_file_snapshot(file_path):
    """Calculate a file hash and verify file consistency."""

    path = Path(file_path)
    sha256 = hashlib.sha256()

    with open(path, "rb") as file:
        before = os.fstat(file.fileno())

        while chunk := file.read(65536):
            sha256.update(chunk)

        after = os.fstat(file.fileno())
        current = path.stat()

        if (
            file_signature(before) != file_signature(after)
            or file_signature(after) != file_signature(current)
        ):
            raise ValueError(
                "File changed during scanning. Please try again."
            )

    return sha256.hexdigest(), after.st_size


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""

    file_hash, _ = calculate_file_snapshot(file_path)

    return file_hash


def load_threat_database():
    """Load, validate, and normalize the local threat database."""

    database_path = (
        Path(__file__).resolve().parent.parent
        / "data"
        / "hashes.json"
    )

    with open(database_path, "r", encoding="utf-8") as database:
        data = json.load(database)

    if not isinstance(data, dict):
        raise ValueError("Invalid threat database structure.")

    malicious_hashes = data.get("malicious_hashes")

    if not isinstance(malicious_hashes, dict):
        raise ValueError("Invalid malicious hashes database.")

    validated_hashes = {}

    for stored_hash, threat_name in malicious_hashes.items():
        if not isinstance(stored_hash, str) or not re.fullmatch(
            r"[a-fA-F0-9]{64}", stored_hash
        ):
            raise ValueError(
                "Invalid SHA-256 hash in threat database."
            )

        if not isinstance(threat_name, str) or not threat_name.strip():
            raise ValueError(
                "Invalid threat name in threat database."
            )

        normalized_hash = stored_hash.lower()

        if normalized_hash in validated_hashes:
            raise ValueError("Duplicate hash in threat database.")

        validated_hashes[normalized_hash] = threat_name.strip()

    return validated_hashes


def check_malware_hash(file_hash):
    """Check a hash against the local threat database."""

    database = load_threat_database()

    return database.get(file_hash.lower())


def analyze_file(file_path, database):
    """Analyze a regular file using a prevalidated threat database."""

    path = Path(file_path)

    if not isinstance(database, dict):
        raise TypeError("Threat database must be a dictionary.")

    if path.is_symlink() or path.is_junction():
        raise ValueError("Symbolic links and junctions are excluded.")

    info = path.lstat()

    if not path.is_file():
        raise ValueError("The specified path is not a regular file.")

    file_hash, file_size = calculate_file_snapshot(path)

    if file_signature(info) != file_signature(path.lstat()):
        raise ValueError(
            "File changed during scanning. Please try again."
        )

    threat = database.get(file_hash)

    if threat:
        status = f"THREAT DETECTED ({threat})"
    else:
        status = "No known threats detected"

    return {
        "file_name": path.name,
        "file_path": str(path),
        "file_size": file_size,
        "sha256": file_hash,
        "threat": threat,
        "status": status
    }


def scan_file(file_path):
    """Perform a standalone file scan and display its results."""

    path = Path(file_path)

    if not path.is_file():
        print("Error: File does not exist.")
        return None

    file_hash, file_size = calculate_file_snapshot(path)
    threat = check_malware_hash(file_hash)

    print("\n===== SENTINEL FILE SCAN =====")
    print(f"File Name: {path.name}")
    print(f"File Size: {file_size} bytes")
    print(f"SHA-256: {file_hash}")
    print("==============================\n")

    if threat:
        status = f"THREAT DETECTED ({threat})"
    else:
        status = "No known threats detected"

    print(f"STATUS: {status}")
    print("==============================\n")

    return {
        "file_name": path.name,
        "file_path": str(path),
        "sha256": file_hash,
        "threat": threat,
        "status": status
    }