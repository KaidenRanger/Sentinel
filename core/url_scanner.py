"""
Sentinel Security - URL Scanning Engine
Version: 0.6.0

Performs static URL analysis to identify suspicious
characteristics associated with phishing and malicious links.

Checks URL structure, HTTPS usage, IP-based hostnames,
user information, URL length, and internationalized domains.

The scanner does not visit websites or download content.
Results are heuristic indicators, not safety guarantees.
"""

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit


def scan_url(url, return_details=False):
    """Analyze a URL for basic security risk indicators."""

    print("\n===== SENTINEL URL SCAN ====")

    # Require string input
    if not isinstance(url, str):
        print("STATUS: Invalid URL input type")
        return False

    # Reject control and invisible formatting characters
    # before the URL parser can remove or normalize them.
    if any(
        unicodedata.category(character) in ("Cc", "Cf", "Cs")
        for character in url
    ):
        print("STATUS: Invalid URL control characters")
        return False

    url = url.strip(" ")

    # Reject empty URLs, whitespace, and backslashes
    if (
        not url
        or any(character.isspace() for character in url)
        or "\\" in url
    ):
        print("STATUS: Invalid URL")
        return False

    # Parse the URL without opening the website
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        print("STATUS: Invalid URL.")
        return False

    # Require an HTTP(S) URL with a hostname
    if parsed.scheme.lower() not in ("http", "https"):
        print("STATUS: Invalid or unsupported URL scheme")
        return False

    if not hostname:
        print("STATUS: Invalid URL hostname")
        return False

    # Validate the hostname and port portion of the URL
    authority = parsed.netloc.rsplit("@", 1)[-1]
    bracketed_host = authority.startswith("[")

    if bracketed_host:
        authority_pattern = r"\[[^\[\]]+\](?::[0-9]+)?"
    else:
        authority_pattern = r"[^:\[\]]+(?::[0-9]+)?"

    if not re.fullmatch(authority_pattern, authority):
        print("STATUS: Invalid URL authority")
        return False

    # Detect IPv4 and IPv6 addresses before DNS validation
    ip_address = None

    try:
        ip_address = ipaddress.ip_address(hostname)
    except ValueError:
        pass

    if bracketed_host and (
        not isinstance(ip_address, ipaddress.IPv6Address)
        or "%" in hostname
    ):
        print("STATUS: Invalid IPv6 hostname")
        return False

    ascii_hostname = hostname

    # Only apply DNS validation to domain names
    if ip_address is None:
        try:
            ascii_hostname = hostname.encode(
                "idna"
            ).decode("ascii")
        except UnicodeError:
            print(
                "STATUS: Invalid hostname "
                "(IDNA encoding failed)"
            )
            return False

        dns_hostname = ascii_hostname.removesuffix(".")

        if not (1 <= len(dns_hostname) <= 253):
            print(
                "STATUS: Invalid hostname "
                "(length out of range)"
            )
            return False

        labels = dns_hostname.split(".")

        if any(
            not re.fullmatch(r"[A-Za-z0-9-]+", label)
            for label in labels
        ):
            print("STATUS: Invalid hostname characters")
            return False

        if any(
            len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        ):
            print(
                "STATUS: Invalid hostname "
                "(DNS formatting failed)"
            )
            return False

    warnings = []

    # Check for an unencrypted HTTP connection
    if parsed.scheme.lower() == "http":
        warnings.append(
            "URL does not use HTTPS (unencrypted connection)"
        )

    # Check whether the hostname is an IP address
    if ip_address is not None:
        warnings.append(
            "URL uses an IP address instead of a domain name"
        )

    # Check for user information in the URL
    if "@" in parsed.netloc:
        warnings.append(
            "URL contains user information (potential phishing)"
        )

    # Check for unusually long URLs
    if len(url) > 200:
        warnings.append(
            "URL is unusually long (potential phishing)"
        )

    # Check for encoded internationalized domain labels
    if any(
        label.lower().startswith("xn--")
        for label in ascii_hostname.split(".")
    ):
        warnings.append(
            "URL contains a Punycode domain label"
        )

    # Flag Unicode hostnames for additional review
    if not hostname.isascii():
        warnings.append(
            "URL contains an internationalized hostname"
        )

    status = (
        "REVIEW RECOMMENDED"
        if warnings
        else "No suspicious URL indicators detected"
    )

    print(f"URL: {url}")
    print(f"Hostname: {hostname}")
    print(f"Scheme: {parsed.scheme.upper()}")

    if port is not None:
        print(f"Port: {port}")

    print(f"\nSTATUS: {status}")

    for warning in warnings:
        print(f"[WARNING] {warning}")

    print("============================\n")

    if return_details:
        return {
            "valid": True,
            "status": status,
            "warnings": warnings
        }

    return True