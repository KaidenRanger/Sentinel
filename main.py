"""
Sentinel Security - Main Application
Version: 0.7.0 (Development)

File scanning, static URL analysis, VirusTotal reputation
lookups, local scan history, and JSON report exporting.
"""

from pathlib import Path
from http.client import HTTPException

from core.scanner import scan_file
from core.url_scanner import scan_url
from core.threat_intel import check_url_reputation
from core.scan_history import (
    get_scan_history,
    get_scan_history_strict,
    save_scan,
    clear_scan_history,
)

from core.reporting import (
    export_report,
    generate_report
)


def record_scan(scan_type, target, status):
    """Save scan results without interrupting the scanner."""

    try:
        save_scan(scan_type, target, status)
        print("[INFO] Scan saved to history.")

    except (OSError, TypeError, ValueError) as error:
        print(f"[WARNING] Could not save history: {error}")


def handle_file_scan():
    """Handle file scanning and record completed results."""

    file_path = input(
        "\nEnter file path (or 'back' to return): "
    ).strip().strip('"')

    if file_path.lower() == "back":
        return

    try:
        if not Path(file_path).is_file():
            print("\n[ERROR] File not found.")
            print("Please try again.")
            return

        result = scan_file(file_path)

        if result is not None:
            record_scan(
                "file",
                result["file_path"],
                result["status"]
            )

    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"\n[ERROR] File scan failed: {error}")


def handle_virustotal(url, status):
    """Request permission and retrieve an existing URL report."""

    print(
        "\n[PRIVACY] A VirusTotal lookup shares the full URL "
        "with an external service."
    )
    print(
        "Avoid submitting URLs containing passwords, "
        "private tokens, or sensitive information."
    )

    permission = input(
        "\nCheck this URL with VirusTotal? (y/n): "
    ).strip().lower()

    if permission not in ("y", "yes"):
        print("\nVirusTotal lookup skipped.")
        return status

    print("\nContacting VirusTotal...")

    try:
        vt_result = check_url_reputation(url)

        if vt_result["status"] != "success":
            print(f"\n[INFO] {vt_result['message']}")

            return status + (
                f" | VirusTotal lookup: {vt_result['status']}"
            )

        print("\n===== VIRUSTOTAL REPORT =====")
        print(f"Malicious: {vt_result['malicious']}")
        print(f"Suspicious: {vt_result['suspicious']}")
        print(f"Harmless: {vt_result['harmless']}")
        print(f"Undetected: {vt_result['undetected']}")
        print("=============================")

        if vt_result["malicious"] > 0:
            print("[WARNING] Malicious detections reported.")

        elif vt_result["suspicious"] > 0:
            print("[WARNING] Suspicious detections reported.")

        else:
            print(
                "No malicious or suspicious detections "
                "in this report."
            )

        print(
            "[INFO] Reputation results do not guarantee "
            "that a URL is safe."
        )

        return status + (
            " | VirusTotal: "
            f"malicious={vt_result['malicious']}, "
            f"suspicious={vt_result['suspicious']}, "
            f"harmless={vt_result['harmless']}, "
            f"undetected={vt_result['undetected']}"
        )

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        HTTPException
    ):
        print("\n[ERROR] VirusTotal lookup failed.")

        return status + " | VirusTotal lookup: error"


def handle_url_scan():
    """Handle static URL scanning and optional reputation lookup."""

    url = input(
        "\nEnter URL (or 'back' to return): "
    ).strip(" ")

    if url.lower() == "back":
        return

    try:
        result = scan_url(url, return_details=True)

        if not result:
            return

        status = result["status"]

        if result["warnings"]:
            status += " | Warnings: " + "; ".join(
                result["warnings"]
            )

        status = handle_virustotal(url, status)

        record_scan("url", url, status)

    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"\n[ERROR] URL scan failed: {error}")


def handle_view_history():
    """Display saved scan records safely."""

    print("\n===== SCAN HISTORY =====")

    try:
        history = get_scan_history()

    except (OSError, ValueError, TypeError) as error:
        print(f"[ERROR] Could not read history: {error}")
        return

    if not isinstance(history, list):
        print("[ERROR] Invalid scan history format.")
        return

    if not history:
        print("No previous scans recorded.")

    else:
        required_fields = (
            "timestamp",
            "scan_type",
            "target",
            "status"
        )

        for index, record in enumerate(history, start=1):
            if not isinstance(record, dict) or not all(
                isinstance(record.get(field), str)
                for field in required_fields
            ):
                print(
                    f"\n[WARNING] Skipping invalid "
                    f"scan record #{index}."
                )
                continue

            print(f"\nScan #{index}")
            print(f"Time: {record['timestamp']}")
            print(f"Type: {record['scan_type']}")
            print(f"Target: {record['target']}")
            print(f"Status: {record['status']}")

    print("========================")


def handle_clear_history():
    """Clear scan history only after explicit confirmation."""

    print("\n===== CLEAR SCAN HISTORY =====")

    print(
        "WARNING: This will delete "
        "all saved scan history."
    )

    confirmation = input(
        "Type YES to confirm, or anything else to cancel: "
    ).strip()

    if confirmation != "YES":
        print("\n[INFO] History deletion canceled.")
        return

    try:
        if clear_scan_history():
            print("\n[SUCCESS] Scan history cleared.")

        else:
            print("\n[ERROR] Could not clear scan history.")

    except OSError:
        print("\n[ERROR] Could not clear scan history.")

def handle_export_report():
    """Export scan history after explicit user confirmation."""

    print("\n===== EXPORT SCAN REPORT =====")

    try:
        history = get_scan_history_strict()

        if not history:
            print("[INFO] No scan history available to export.")
            return

        print(f"Available scan records: {len(history)}")

        print(
            "\n[PRIVACY] Exported reports may contain "
            "sensitive file paths, URLs, and scan results."
        )

        print(
            "Reports are unencrypted JSON files and may "
            "be synchronized by cloud storage software."
        )

        confirmation = input(
            "\nExport scan report? (y/n): "
        ).strip().lower()

        if confirmation not in ("y", "yes"):
            print("\n[INFO] Report export canceled.")
            return

        destination = export_report(history)

        print("\n[SUCCESS] Scan report exported.")
        print(f"Report location: {destination}")
        print(f"Total records exported: {len(history)}")

    except FileExistsError:
        print(
            "\n[ERROR] Report already exists. "
            "No existing report was overwritten."
        )

    except (OSError, ValueError, TypeError) as error:
        print(f"\n[ERROR] Report export failed: {error}")

def handle_threat_summary():
    """Display classified security findings from scan history."""

    print("\n===== SENTINEL THREAT SUMMARY =====")

    try:
        history = get_scan_history_strict()

        report = generate_report(history)

        scan_summary = report["summary"]
        threat_summary = report["threat_summary"]

        if scan_summary["total_scans"] == 0:
            print("[INFO] No scan history available to analyze.")
            return

        print("\n----- SCAN OVERVIEW -----")

        print(
            f"Total scans: {scan_summary['total_scans']}"
        )

        print(
            f"File scans: {scan_summary['file_scans']}"
        )

        print(
            f"URL scans: {scan_summary['url_scans']}"
        )

        print("\n----- THREAT CLASSIFICATIONS -----")

        print(
            f"Known threats: "
            f"{threat_summary['known_threat']}"
        )

        print(
            f"Malicious reputation: "
            f"{threat_summary['malicious_reputation']}"
        )

        print(
            f"Review recommended: "
            f"{threat_summary['review_recommended']}"
        )

        print(
            f"No indicators detected: "
            f"{threat_summary['no_indicators_detected']}"
        )

        print(
            f"Inconclusive results: "
            f"{threat_summary['inconclusive']}"
        )

        print("\n----- REPUTATION LOOKUPS -----")

        print(
            f"Completed lookups: "
            f"{threat_summary['completed_reputation_lookups']}"
        )

        print(
            f"Failed lookups: "
            f"{threat_summary['failed_reputation_lookups']}"
        )

        print(
            f"Unrecognized results: "
            f"{threat_summary['unrecognized_reputation_results']}"
        )

        print("\n----- SECURITY NOTICE -----")

        print(
            "This summary is based on previously recorded "
            "scan results."
        )

        print(
            "No detected indicators does not guarantee "
            "that a file or URL is safe."
        )

        print(
            "Reputation lookup counts are separate "
            "from threat classifications."
        )

        print("===================================")

    except (OSError, ValueError, TypeError, KeyError) as error:
        print(
            f"\n[ERROR] Threat summary generation failed: "
            f"{error}"
        )


def run_menu():
    """Display the main menu and process user selections."""

    print("================================")
    print("       SENTINEL SECURITY        ")
    print("================================")
    print("File and URL Threat Scanner")
    print("Version: 0.7.0 (Development)")

    while True:
        print("\n===== MAIN MENU =====")
        print("1. Scan a File")
        print("2. Scan a URL")
        print("3. View Scan History")
        print("4. Clear Scan History")
        print("5. Export Scan Report")
        print("6. View Threat Summary")
        print("7. Exit Sentinel")

        choice = input(
            "\nSelect an option (1-7): "
        ).strip()

        if choice == "1":
            handle_file_scan()

        elif choice == "2":
            handle_url_scan()

        elif choice == "3":
            handle_view_history()

        elif choice == "4":
            handle_clear_history()

        elif choice == "5":
            handle_export_report()

        elif choice == "6":
            handle_threat_summary()

        elif choice == "7":
            print("\nExiting Sentinel Security. Stay safe!")
            break

        else:
            print("\n[ERROR] Invalid selection.")
            print("Please enter 1, 2, 3, 4, 5, 6, or 7.")


def main():
    """Run Sentinel and handle application interruption."""

    try:
        run_menu()

    except (KeyboardInterrupt, EOFError):
        print("\n\n[INFO] Sentinel session interrupted.")
        print("Exiting Sentinel Security. Stay safe!")


if __name__ == "__main__":
    main()