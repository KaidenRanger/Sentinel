"""
Sentinel Security - Threat Reporting Engine
Version: 0.7.0 (Development)

Classifies recorded scan results and generates
summaries of security findings.

Classification does not guarantee that a scanned
file or URL is safe.
"""

import re


THREAT_CATEGORIES = (
    "known_threat",
    "malicious_reputation",
    "review_recommended",
    "no_indicators_detected",
    "inconclusive"
)


REPUTATION_PATTERN = re.compile(
    r"VirusTotal: "
    r"malicious=([0-9]+), "
    r"suspicious=([0-9]+), "
    r"harmless=([0-9]+), "
    r"undetected=([0-9]+)"
)


def classify_scan(record):
    """Classify an individual recorded scan result."""

    if not isinstance(record, dict):
        raise ValueError("Invalid scan record format.")

    scan_type = record.get("scan_type")
    status = record.get("status")

    if scan_type not in ("file", "url"):
        raise ValueError("Unsupported scan type.")

    if not isinstance(status, str) or not status.strip():
        raise ValueError("Invalid scan status.")

    if scan_type == "file":
        return classify_file_status(status)

    return classify_url_status(status)


def classify_file_status(status):
    """Interpret a recorded file scan status."""

    category = "inconclusive"

    if re.fullmatch(
        r"THREAT DETECTED \(.+\)",
        status
    ):
        category = "known_threat"

    elif status == "No known threats detected":
        category = "no_indicators_detected"

    return {
        "classification": category,
        "reputation_lookup": "not_applicable"
    }


def classify_url_status(status):
    """Interpret static URL and reputation findings."""

    sections = status.split(" | ")
    local_status = sections[0]

    category = "inconclusive"
    reputation_lookup = "not_recorded"

    malicious = 0
    suspicious = 0
    harmless = 0
    undetected = 0

    unrecognized_details = False
    reputation_sections = []

    for section in sections[1:]:

        if section.startswith("Warnings: "):
            if local_status != "REVIEW RECOMMENDED":
                unrecognized_details = True

        elif section.startswith(
            ("VirusTotal:", "VirusTotal lookup:")
        ):
            reputation_sections.append(section)

        else:
            unrecognized_details = True

    if len(reputation_sections) > 1:
        reputation_lookup = "unrecognized"

    elif len(reputation_sections) == 1:

        reputation_status = reputation_sections[0]

        if reputation_status == "VirusTotal lookup: error":
            reputation_lookup = "failed"

        else:
            match = REPUTATION_PATTERN.fullmatch(
                reputation_status
            )

            if match is None:
                reputation_lookup = "unrecognized"

            else:
                try:
                    (
                        malicious,
                        suspicious,
                        harmless,
                        undetected
                    ) = map(int, match.groups())

                    reputation_lookup = "reported"

                except ValueError:
                    reputation_lookup = "unrecognized"

    # Malicious reputation findings take priority.
    if malicious > 0:
        category = "malicious_reputation"

    # Preserve suspicious findings from either scanner.
    elif (
        suspicious > 0
        or local_status == "REVIEW RECOMMENDED"
    ):
        category = "review_recommended"

    # Only classify recognized, completed local analysis
    # without detected indicators.
    elif (
        local_status
        == "No suspicious URL indicators detected"
    ):
        if (
            reputation_lookup in ("failed", "unrecognized")
            or unrecognized_details
        ):
            category = "inconclusive"

        elif (
            reputation_lookup == "reported"
            and harmless == 0
        ):
            category = "inconclusive"

        else:
            category = "no_indicators_detected"

    return {
        "classification": category,
        "reputation_lookup": reputation_lookup
    }


def generate_threat_summary(history):
    """Generate classification totals from scan history."""

    if not isinstance(history, list):
        raise ValueError("Invalid scan history format.")

    summary = {
        category: 0
        for category in THREAT_CATEGORIES
    }

    summary["total_scans"] = len(history)
    summary["failed_reputation_lookups"] = 0
    summary["completed_reputation_lookups"] = 0
    summary["unrecognized_reputation_results"] = 0

    for record in history:

        result = classify_scan(record)

        summary[result["classification"]] += 1

        reputation = result["reputation_lookup"]

        if reputation == "failed":
            summary["failed_reputation_lookups"] += 1

        elif reputation == "reported":
            summary["completed_reputation_lookups"] += 1

        elif reputation == "unrecognized":
            summary["unrecognized_reputation_results"] += 1

    return summary