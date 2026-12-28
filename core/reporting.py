"""
Sentinel Security - Reporting Engine
Version: 0.7.0 (Development)

Generates and exports structured scan reports from
local scan history.

Provides report metadata, scan summaries, threat
classification, record validation, URL privacy
protection, and JSON export.
"""

import json
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from core.scan_history import sanitize_url
from core.threat_reporting import (
    classify_scan,
    generate_threat_summary
)


REPORT_VERSION = "1.1"
SENTINEL_VERSION = "0.7.0"

REPORTS_DIRECTORY = (
    Path(__file__).resolve().parent.parent / "reports"
)


def validate_scan_record(record):
    """Validate an individual scan history record."""

    required_fields = (
        "timestamp",
        "scan_type",
        "target",
        "status"
    )

    if not isinstance(record, dict):
        raise ValueError("Invalid scan record format.")

    for field in required_fields:
        value = record.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Invalid scan record field: {field}"
            )

    if record["scan_type"] not in ("file", "url"):
        raise ValueError("Unsupported scan type.")

    validated_record = {
        field: record[field]
        for field in required_fields
    }

    if validated_record["scan_type"] == "url":
        validated_record["target"] = sanitize_url(
            validated_record["target"]
        )

    return validated_record


def generate_report(history):
    """Generate a structured report from scan history."""

    if not isinstance(history, list):
        raise ValueError("Invalid scan history format.")

    validated_scans = [
        validate_scan_record(record)
        for record in history
    ]

    file_scans = sum(
        record["scan_type"] == "file"
        for record in validated_scans
    )

    url_scans = sum(
        record["scan_type"] == "url"
        for record in validated_scans
    )

    threat_summary = generate_threat_summary(
        validated_scans
    )

    scans = []

    for record in validated_scans:

        classification = classify_scan(record)

        classified_record = {
            **record,
            **classification
        }

        scans.append(classified_record)

    return {
        "report_version": REPORT_VERSION,
        "sentinel_version": SENTINEL_VERSION,
        "generated_at": datetime.now(
            ZoneInfo("America/New_York")
        ).isoformat(),
        "summary": {
            "total_scans": len(scans),
            "file_scans": file_scans,
            "url_scans": url_scans
        },
        "threat_summary": threat_summary,
        "scans": scans
    }


def export_report(history, destination=None):
    """Export a scan report without overwriting files."""

    report = generate_report(history)

    report_content = json.dumps(
        report,
        indent=4,
        ensure_ascii=True
    ) + "\n"

    if destination is None:
        REPORTS_DIRECTORY.mkdir(
            parents=True,
            exist_ok=True
        )

        timestamp = datetime.fromisoformat(
            report["generated_at"]
        ).strftime("%Y%m%d_%H%M%S_%f")

        destination = (
            REPORTS_DIRECTORY
            / f"sentinel_report_{timestamp}.json"
        )

    destination = Path(destination)

    if destination.suffix.lower() != ".json":
        raise ValueError(
            "Report destination must be a JSON file."
        )

    # Exclusive creation prevents overwriting existing files.
    report_file = destination.open(
        "x",
        encoding="utf-8"
    )

    try:
        with report_file as file:
            file.write(report_content)

    except (OSError, UnicodeError):
        # Attempt to remove an incomplete report.
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass

        raise

    return destination