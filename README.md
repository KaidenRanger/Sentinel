
# Sentinel Security

[![Sentinel Automated Tests](https://github.com/KaidenRanger/Sentinel/actions/workflows/tests.yml/badge.svg?branch=develop%2Fv0.7.0)](https://github.com/KaidenRanger/Sentinel/actions/workflows/tests.yml)

**Version:** 0.6.0

**Development Status:** Active Development

Sentinel Security is a Python-based command-line cybersecurity tool designed to analyze files and URLs for potential security threats.

The project demonstrates file hashing, static URL analysis, threat intelligence integration, local data management, privacy protection, defensive programming, software reliability, and automated testing.

## Release Highlights

Sentinel Security v0.6.0 introduces persistent scan history, enhanced privacy protection, stronger input validation, improved application stability, and expanded automated testing.

| Release Metric | Result |
|---|---:|
| Automated tests | 100/100 passed |
| Manual functional checks | 16/16 passed |
| Consecutive successful test runs | 10 |
| Final automated test executions | 1,000 |
| Observed failures during final reliability testing | 0 |

Testing was performed on Windows using Python 3.14.2.

These results demonstrate successful testing of the implemented functionality but do not constitute a comprehensive security audit.

## Features

### 1. File Scanning

- Calculates SHA-256 hashes of files.
- Processes files in memory-efficient 64 KB chunks.
- Compares hashes against a local JSON threat database.
- Identifies files matching known threat hashes.
- Validates threat database structure and stored SHA-256 hashes.
- Validates threat names.
- Normalizes uppercase and lowercase threat hashes.
- Rejects duplicate hashes with differing capitalization.
- Handles missing files and database failures.
- Detects common file modifications and replacement scenarios during hashing.
- Performs local analysis without uploading files.

File consistency protection is best-effort and does not prevent every possible concurrent file modification.

### 2. URL Scanning

- Validates HTTP and HTTPS URLs.
- Detects unencrypted HTTP connections.
- Flags IPv4 and IPv6 addresses used as hostnames.
- Identifies URLs containing user information.
- Detects unusually long URLs.
- Flags Punycode domain labels.
- Flags internationalized hostnames.
- Validates hostname structure and DNS label formatting.
- Validates explicit port numbers.
- Rejects malformed URL authorities.
- Rejects control characters and invisible formatting characters.
- Rejects ambiguous backslashes and embedded whitespace.
- Handles invalid input types without crashing.
- Rejects unsupported URL schemes.

URL scanning is static and does not visit target websites, resolve DNS, or download website content.

### 3. VirusTotal Threat Intelligence

- Integrates with VirusTotal API v3.
- Retrieves existing URL reputation reports.
- Displays malicious, suspicious, harmless, and undetected counts.
- Requests explicit user permission before each external lookup.
- Displays a privacy notice before requesting permission.
- Validates returned detection counts and response structures.
- Rejects negative, missing, and incorrectly typed detection counts.
- Blocks HTTP redirects during API requests.
- Handles missing API keys and whitespace-only credentials.
- Handles unavailable reports, unauthorized requests, rate limits, and network errors.
- Preserves local URL scan results when reputation lookups fail.

The integration retrieves existing reports and does not submit URLs for new scans.

**Privacy notice:** VirusTotal lookups transmit the full URL to an external service. Avoid submitting URLs containing credentials, private tokens, or confidential information.

**Verification status:** A successful live VirusTotal lookup was verified during earlier development. The updated v0.6.0 integration has been tested using mocked API responses. Live API connectivity following the latest security improvements has not been reverified.

### 4. Local Scan History

- Automatically records completed file and URL scans.
- Stores scan records in a local JSON file.
- Records timestamps, scan types, targets, and results.
- Uses Eastern Time with daylight saving time support.
- Preserves scan history between application sessions.
- Allows users to view previous scan results.
- Uses atomic file replacement to reduce the risk of history corruption.
- Preserves existing history when a write operation fails.
- Rejects corrupted history data during save operations.
- Cleans up temporary history files after handled write failures.
- Skips malformed individual history records during display.
- Excludes private scan history and temporary history files from Git.

### 5. Scan History Management

- Provides a dedicated Clear Scan History menu option.
- Displays a warning before deleting saved records.
- Requires the user to type `YES` to confirm deletion.
- Allows users to cancel without losing saved records.
- Handles deletion failures gracefully.

### 6. URL History Privacy Protection

Sentinel sanitizes URL targets before saving them to local scan history.

The sanitization process removes:

- Embedded usernames and passwords.
- URL query parameters.
- Authentication tokens contained in query parameters.
- API keys contained in query parameters.
- URL fragments.

Example original URL containing fictional credentials:

```text
https://admin:password@example.com/login?token=abc123#session456
```

Saved history target:

```text
https://example.com/login
```

The original URL is still used for analysis. Only the saved URL target is sanitized.

This feature does not modify existing history records, remove sensitive information embedded in URL paths or hostnames, or sanitize URLs displayed in the terminal or transmitted to VirusTotal.

### 7. Application Stability

- Provides a consistent five-option command-line menu.
- Separates menu operations into dedicated functions.
- Supports returning to the main menu during scan input.
- Handles invalid menu selections.
- Handles file scanning and database errors.
- Handles VirusTotal lookup failures without terminating local scanning.
- Handles scan history storage failures.
- Handles keyboard interruptions and end-of-input gracefully.
- Provides clear security warnings and error messages.

### 8. Automated Testing

Sentinel uses Python's built-in `unittest` framework.

The automated test suite covers:

- SHA-256 hash calculation.
- Empty files and multi-chunk file processing.
- Threat database validation.
- Known and unknown threat hash detection.
- File consistency protection.
- File scanning integration.
- URL validation and security warnings.
- IPv4 and IPv6 address handling.
- Malformed URLs and invalid input types.
- VirusTotal API response validation.
- HTTP redirect protection.
- External lookup permission.
- Scan history storage and retrieval.
- Atomic history writes and failure handling.
- URL history sanitization.
- History deletion confirmation.
- Application navigation and error handling.
- Graceful application termination.

## Automated Test Results

| Test Module | Tests Passed |
|---|---:|
| Main application | 17/17 |
| Scan history | 18/18 |
| File scanner | 22/22 |
| Threat intelligence | 13/13 |
| URL scanner | 30/30 |
| **Total** | **100/100** |

The final automated test suite was executed ten consecutive times, completing 1,000 test executions without an observed failure.

All automated tests run without requiring a real VirusTotal API key or live network requests.

Temporary files and mocked operations are used to protect actual scan history and avoid external API requests during testing.

## Manual Verification

The final release was manually tested on Windows.

| Manual Check | Result |
|---|---|
| Known threat hash detection | PASS |
| Unknown file hash detection | PASS |
| Nonexistent file handling | PASS |
| Normal HTTPS URL | PASS |
| Unencrypted HTTP warning | PASS |
| IPv4 address detection | PASS |
| IPv6 address detection | PASS |
| Invalid port rejection | PASS |
| Invalid URL rejection | PASS |
| VirusTotal privacy notice | PASS |
| VirusTotal permission declined | PASS |
| Missing API key handling | PASS |
| Scan history saving | PASS |
| Scan history retrieval | PASS |
| History deletion cancellation | PASS |
| Graceful application exit | PASS |

Confirmed history deletion is covered by automated tests to avoid deleting existing personal scan records during manual verification.

## Requirements

- Python 3.14 (tested with Python 3.14.2).
- Git for cloning the repository.
- `tzdata` package for time zone support on Windows.
- Internet access for dependency installation and optional VirusTotal lookups.
- VirusTotal API key for optional reputation lookups.

Most functionality uses Python's standard library.

Local file scanning and static URL analysis do not require an internet connection or API key after installation.

## Installation

Clone the repository:

```bash
git clone https://github.com/KaidenRanger/Sentinel.git
cd Sentinel
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required dependency:

```powershell
python -m pip install -r requirements.txt
```

## Running Sentinel

From the project root:

```powershell
python main.py
```

Alternatively, run Sentinel directly using the virtual environment:

```powershell
.\.venv\Scripts\python.exe main.py
```

Main menu:

```text
===== MAIN MENU =====
1. Scan a File
2. Scan a URL
3. View Scan History
4. Clear Scan History
5. Exit Sentinel
```

Enter `back` at a file or URL input prompt to return to the main menu.

## Testing the File Scanner

Sentinel includes a harmless test file whose SHA-256 hash is registered in the local threat database.

Select menu option `1` and enter:

```text
tests\sentinel_test.txt
```

Expected result:

```text
STATUS: THREAT DETECTED (TEST_THREAT)
```

The test file is not actual malware. It is included to demonstrate known-hash detection.

## Testing the URL Scanner

Example normal HTTPS URL:

```text
https://example.com
```

Expected result:

```text
STATUS: No suspicious URL indicators detected
```

Example URL containing suspicious indicators:

```text
http://192.0.2.1/login
```

Expected result:

```text
STATUS: REVIEW RECOMMENDED
[WARNING] URL does not use HTTPS (unencrypted connection)
[WARNING] URL uses an IP address instead of a domain name
```

Sentinel does not connect to either target during static URL analysis.

## Configuring VirusTotal

Create a VirusTotal account and obtain an API key.

In PowerShell 7 or later, configure the key for the current terminal session:

```powershell
$env:VT_API_KEY = Read-Host "Enter VirusTotal API key" -AsSecureString | ConvertFrom-SecureString -AsPlainText
```

This method avoids typing the API key directly into a command that could be saved in terminal history.

The key is stored as an environment variable for the current session. Environment variables are not encrypted secret storage.

To remove the key from the current session:

```powershell
Remove-Item Env:VT_API_KEY -ErrorAction SilentlyContinue
```

API key security recommendations:

- Never commit API keys to GitHub.
- Never hardcode API keys in source files.
- Avoid displaying API keys in terminal output.
- Revoke or rotate credentials that may have been exposed.
- Do not reuse potentially compromised credentials.

The key must be configured again when starting a new terminal session unless it is managed separately.

VirusTotal integration is optional. Local file and URL scanning remain available without an API key.

## Running Tests

Run all automated tests from the project root:

```powershell
python -m unittest discover -s tests -t . -v
```

Expected result:

```text
Ran 100 tests in ...

OK
```

Run ten consecutive reliability tests in PowerShell:

```powershell
for ($i = 1; $i -le 10; $i++) { Write-Host "===== TEST RUN $i OF 10 ====="; python -m unittest discover -s tests -t . -q; if ($LASTEXITCODE -ne 0) { break } }
```

The loop stops if a test run fails.

Automated tests do not require a VirusTotal API key or live network requests.

## Project Structure

```text
Sentinel/
├── core/
│   ├── __init__.py
│   ├── scanner.py
│   ├── url_scanner.py
│   ├── threat_intel.py
│   └── scan_history.py
├── data/
│   ├── hashes.json
│   └── scan_history.json
├── tests/
│   ├── __init__.py
│   ├── test_main.py
│   ├── test_scanner.py
│   ├── test_url_scanner.py
│   ├── test_threat_intel.py
│   ├── test_scan_history.py
│   └── sentinel_test.txt
├── main.py
├── .gitignore
├── requirements.txt
└── README.md
```

The `data/scan_history.json` file is generated locally when scan records are saved. It is excluded from Git version control.

## Application Architecture

| Module | Responsibility |
|---|---|
| `main.py` | Menu navigation, application control, and engine integration |
| `core/scanner.py` | SHA-256 hashing and local threat database validation |
| `core/url_scanner.py` | Static URL validation and heuristic security analysis |
| `core/threat_intel.py` | Optional VirusTotal reputation lookups |
| `core/scan_history.py` | Local history storage, retrieval, sanitization, and deletion |
| `data/hashes.json` | Local threat hash database |
| `tests/` | Automated unit and integration tests |

## Security and Privacy Design

Sentinel implements defensive programming practices intended to improve application reliability and reduce unnecessary exposure of sensitive information.

These practices include:

- Local-first file and URL analysis.
- Explicit consent before external reputation lookups.
- HTTP redirect blocking for VirusTotal requests.
- Strict API response validation.
- Threat database validation.
- File consistency checks.
- URL history sanitization.
- Atomic scan history writes.
- Confirmed history deletion.
- Git exclusion rules for local history and environment files.
- Automated regression testing.

A preliminary repository review checked tracked filenames, historical filenames, and credential-related indicators.

No unexpected filenames were identified during these checks. An exact historical API key search was not completed because no API key was configured.

This preliminary review does not establish that the repository is free of secrets or security vulnerabilities.

## Security and Privacy Limitations

Sentinel is an educational cybersecurity project, not a replacement for professional antivirus or endpoint protection.

### File Scanning Limitations

- A clean hash lookup does not prove a file is safe.
- Detection is limited to hashes registered in the local threat database.
- The included database is a demonstration database, not a comprehensive malware intelligence feed.
- Sentinel does not perform behavioral malware analysis.
- File consistency checks cannot detect every possible concurrent modification.
- Windows file consistency checks do not rely on the deprecated `st_ctime_ns` field.
- Identical duplicate JSON keys may be overwritten by the JSON parser before validation.

### URL Scanning Limitations

- A URL without suspicious indicators may still be malicious.
- Suspicious indicators do not necessarily mean a URL is malicious.
- Static URL analysis does not inspect website content.
- Sentinel does not resolve DNS or verify website certificates.
- URL parsing may differ from browser behavior.
- Some legitimate but unusual URL formats may be rejected.

### VirusTotal Limitations

- Detection counts do not guarantee safety.
- Reputation reports may be unavailable or outdated.
- API availability is subject to account permissions and rate limits.
- Lookups transmit the full URL to an external service.
- HTTP redirects are intentionally blocked, including legitimate redirects.
- Live connectivity following the v0.6.0 security improvements remains unverified.

### Local Data and Privacy Limitations

- Scan history is stored as unencrypted JSON.
- Saved file paths may contain sensitive information.
- URL sanitization does not remove sensitive information embedded in URL paths or hostnames.
- URL sanitization does not retroactively modify existing history.
- Original URLs may appear in terminal output.
- Unreadable or malformed history files may appear empty when viewed.
- Atomic writes do not guarantee protection against every hardware failure or concurrent write.
- Clearing scan history does not guarantee secure erasure or removal from backups.
- Git exclusion rules do not encrypt local data.

### Testing Limitations

- Passing tests does not guarantee that software is free of vulnerabilities.
- Test count alone does not establish complete source code coverage.
- Mocked API tests do not replace live integration testing.
- Final release verification was performed on Windows.
- The project has not undergone an independent professional security audit.

Users should avoid scanning or submitting URLs containing real credentials or confidential information.

## Version History

### v0.6.0 - Scan History, Privacy, and Security Hardening

- Added persistent local scan history.
- Added Eastern Time timestamps with daylight saving support.
- Reorganized the project into core, data, and tests directories.
- Added scan history viewing and confirmed deletion.
- Added URL sanitization before saving scan history.
- Added atomic scan history writes and failure protection.
- Added strict threat database validation.
- Added best-effort file consistency protection.
- Resolved a Windows file metadata compatibility issue.
- Improved IPv4 and IPv6 address handling.
- Strengthened URL parsing and input validation.
- Added strict VirusTotal API response validation.
- Added HTTP redirect protection.
- Added explicit external lookup privacy notices.
- Refactored the main application into dedicated functions.
- Improved application error handling and termination.
- Added dependency installation through requirements.txt.
- Expanded automated testing from 19 to 100 tests.
- Completed 16 manual functional checks.
- Completed 1,000 successful automated test executions during final reliability testing.

### v0.5.0 - Threat Intelligence Integration

- Added VirusTotal API v3 integration.
- Added user consent before external lookups.
- Added API error handling.
- Improved URL validation.
- Added explicit URL validation return values.
- Expanded automated testing to 19 tests.

### v0.4.0 - URL Scanner Improvements

- Improved URL parsing and hostname validation.
- Added phishing-related URL warning indicators.
- Expanded URL scanning tests.

## Development Progress

| Development Milestone | Automated Tests |
|---|---:|
| v0.5.0 | 19 |
| Initial v0.6.0 Release Candidate | 36 |
| Scan history hardening | 42 |
| Threat intelligence hardening | 50 |
| File scanner hardening | 70 |
| URL scanner hardening | 86 |
| v0.6.0 final release testing | 100 |

The v0.6.0 release adds 81 automated tests compared with v0.5.0, representing approximately 426% growth in test count.

## Planned Improvements

Potential improvements for future releases include:

- Exportable JSON scan reports.
- Improved threat reporting.
- Directory scanning.
- Improved threat database management.
- Additional automated tests.
- Automated testing through GitHub Actions.
- Expanded cross-platform verification.
- Improved scan history storage and privacy controls.

## Disclaimer

Sentinel Security is intended for educational and authorized security analysis only.

Users are responsible for ensuring they have permission to analyze files and URLs.

Sentinel provides security indicators and reputation information, not definitive guarantees of safety.
