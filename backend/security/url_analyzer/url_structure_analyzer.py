
"""
TRACEON AI - URL Structure Analyzer
Phase 3.1 - Final Version

Purpose:
Safely parse, normalize, validate and extract structural components
from URLs for downstream threat detection modules.

This module extracts structural intelligence.
It does NOT independently declare a URL malicious.
"""

import re
import ipaddress
from urllib.parse import urlparse, parse_qsl, unquote


# ==========================================================
# CONFIGURATION
# ==========================================================

SUPPORTED_SCHEMES = {"http", "https", "ftp"}

COMMON_SECOND_LEVEL_SUFFIXES = {
    "co.in", "com.in", "net.in", "org.in", "gov.in",
    "ac.in", "edu.in", "co.uk", "org.uk", "gov.uk",
    "ac.uk", "com.au", "net.au", "org.au", "co.jp",
    "co.kr", "com.br", "com.cn", "com.sg", "co.nz",
}

MAX_URL_LENGTH = 2048
MAX_HOSTNAME_LENGTH = 253
MAX_LABEL_LENGTH = 63

ENCODED_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
CONTROL_CHARACTER_PATTERN = re.compile(r"[\x00-\x1f\x7f]")
SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
HOST_LABEL_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"
)


# ==========================================================
# BASIC UTILITIES
# ==========================================================

def is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4 or IPv6 address."""

    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def normalize_hostname(hostname: str) -> str:
    """
    Normalize hostname:
    - Lowercase
    - Remove trailing dot
    - Convert Unicode to IDNA/Punycode
    """

    if not hostname:
        return ""

    hostname = hostname.lower().strip().rstrip(".")

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeEncodeError):
        return ""

    return hostname.lower()


def validate_hostname(hostname: str) -> tuple:
    """
    Validate hostname structure.

    Returns:
        (is_valid, error_message)
    """

    if not hostname:
        return False, "Hostname is empty"

    if len(hostname) > MAX_HOSTNAME_LENGTH:
        return False, "Hostname exceeds maximum length"

    # IP addresses are valid host identifiers.
    if is_ip_address(hostname):
        return True, None

    # Reject whitespace and URL-invalid hostname characters.
    if any(char.isspace() for char in hostname):
        return False, "Hostname contains whitespace"

    if any(char in hostname for char in "/\\:@?#"):
        return False, "Hostname contains invalid characters"

    # Reject empty domain labels.
    labels = hostname.split(".")

    if any(not label for label in labels):
        return False, "Hostname contains empty labels"

    # Validate every label.
    for label in labels:

        if len(label) > MAX_LABEL_LENGTH:
            return False, "Hostname label exceeds maximum length"

        if not HOST_LABEL_PATTERN.fullmatch(label):
            return False, "Hostname contains invalid label structure"

    # Require at least two labels for a domain hostname.
    if len(labels) < 2:
        return False, "Hostname must contain at least two labels"

    # Validate final label.
    if len(labels[-1]) < 2:
        return False, "Invalid top-level domain"

    return True, None


def extract_domain_labels(hostname: str) -> list:
    """Return hostname labels."""

    if not hostname:
        return []

    return hostname.split(".")


def get_approximate_root_domain(hostname: str) -> str:
    """
    Extract approximate root domain.

    NOTE:
    This is not a Public Suffix List implementation.
    For production accuracy, use a maintained PSL library.
    """

    if not hostname:
        return ""

    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass

    labels = extract_domain_labels(hostname)

    if len(labels) <= 2:
        return hostname

    last_two = ".".join(labels[-2:])
    last_three = ".".join(labels[-3:])

    if last_two in COMMON_SECOND_LEVEL_SUFFIXES:
        return last_three

    return last_two


def extract_subdomains(hostname: str) -> list:
    """Extract subdomain labels relative to approximate root domain."""

    if not hostname or is_ip_address(hostname):
        return []

    root_domain = get_approximate_root_domain(hostname)

    if hostname == root_domain:
        return []

    if hostname.endswith("." + root_domain):
        prefix = hostname[:-(len(root_domain) + 1)]
        return prefix.split(".")

    return []


def detect_percent_encoding(value: str) -> bool:
    """Detect percent-encoded bytes in a string."""

    if not value:
        return False

    return bool(ENCODED_PATTERN.search(value))


def detect_unicode_hostname(original_hostname: str) -> bool:
    """Detect non-ASCII characters in original hostname."""

    if not original_hostname:
        return False

    return any(ord(char) > 127 for char in original_hostname)


# ==========================================================
# URL STRUCTURE ANALYSIS
# ==========================================================

def analyze_url_structure(url: str) -> dict:
    """
    Analyze and extract structural information from a URL.

    This function does not make a malicious/legitimate verdict.
    """

    # ------------------------------------------------------
    # 1. INPUT VALIDATION
    # ------------------------------------------------------

    if not isinstance(url, str) or not url.strip():

        return {
            "success": False,
            "error": "URL must be a non-empty string",
        }

    original_url = url.strip()

    if CONTROL_CHARACTER_PATTERN.search(original_url):

        return {
            "success": False,
            "url": original_url,
            "error": "URL contains control characters",
        }

    # ------------------------------------------------------
    # 2. LENGTH ANALYSIS
    # ------------------------------------------------------

    url_length = len(original_url)
    is_long_url = url_length > MAX_URL_LENGTH

    # ------------------------------------------------------
    # 3. SCHEME NORMALIZATION
    # ------------------------------------------------------

    candidate_url = original_url

    if not SCHEME_PATTERN.match(candidate_url):
        candidate_url = "https://" + candidate_url

    # ------------------------------------------------------
    # 4. PARSING
    # ------------------------------------------------------

    try:

        parsed = urlparse(candidate_url)

        scheme = parsed.scheme.lower()

        hostname_original = parsed.hostname or ""

        hostname = normalize_hostname(hostname_original)

        port = parsed.port

        username = parsed.username

        password = parsed.password

    except (ValueError, TypeError, UnicodeError):

        return {
            "success": False,
            "url": original_url,
            "error": "Malformed URL",
        }

    # ------------------------------------------------------
    # 5. HOST VALIDATION
    # ------------------------------------------------------

    if not hostname:

        return {
            "success": False,
            "url": original_url,
            "error": "Hostname could not be extracted",
        }

    hostname_valid, hostname_error = validate_hostname(hostname)

    if not hostname_valid:

        return {
            "success": False,
            "url": original_url,
            "normalized_url": candidate_url,
            "hostname": hostname,
            "error": hostname_error,
        }

    # ------------------------------------------------------
    # 6. DOMAIN INFORMATION
    # ------------------------------------------------------

    is_ip = is_ip_address(hostname)

    root_domain = get_approximate_root_domain(hostname)

    subdomains = extract_subdomains(hostname)

    domain_labels = extract_domain_labels(hostname)

    # ------------------------------------------------------
    # 7. PATH ANALYSIS
    # ------------------------------------------------------

    path = parsed.path or "/"

    path_segments = [
        segment
        for segment in path.split("/")
        if segment
    ]

    decoded_path = unquote(path)

    path_has_encoding = detect_percent_encoding(path)

    # ------------------------------------------------------
    # 8. QUERY ANALYSIS
    # ------------------------------------------------------

    try:

        query_parameters = parse_qsl(
            parsed.query,
            keep_blank_values=True,
        )

    except ValueError:

        query_parameters = []

    query_keys = [
        key for key, _ in query_parameters
    ]

    query_values = [
        value for _, value in query_parameters
    ]

    query_has_encoding = detect_percent_encoding(parsed.query)

    # ------------------------------------------------------
    # 9. FRAGMENT ANALYSIS
    # ------------------------------------------------------

    fragment = parsed.fragment or ""

    # ------------------------------------------------------
    # 10. USERINFO DETECTION
    # ------------------------------------------------------

    contains_userinfo = (
        username is not None
        or password is not None
    )

    # ------------------------------------------------------
    # 11. SCHEME ANALYSIS
    # ------------------------------------------------------

    is_supported_scheme = scheme in SUPPORTED_SCHEMES

    uses_https = scheme == "https"

    # ------------------------------------------------------
    # 12. STRUCTURAL INDICATORS
    # ------------------------------------------------------

    indicators = []

    if is_ip:
        indicators.append("ip_based_hostname")

    if subdomains:
        indicators.append("subdomains_present")

    if contains_userinfo:
        indicators.append("userinfo_present")

    if not is_supported_scheme:
        indicators.append("unsupported_scheme")

    if not uses_https:
        indicators.append("non_https_scheme")

    if is_long_url:
        indicators.append("long_url")

    if path_has_encoding:
        indicators.append("encoded_path")

    if query_has_encoding:
        indicators.append("encoded_query")

    if fragment:
        indicators.append("fragment_present")

    if detect_unicode_hostname(hostname_original):
        indicators.append("unicode_hostname")

    if "xn--" in hostname:
        indicators.append("punycode_hostname")

    # ------------------------------------------------------
    # 13. RESULT
    # ------------------------------------------------------

    return {
        "success": True,

        "url": original_url,

        "normalized_url": candidate_url,

        "scheme": scheme,

        "supported_scheme": is_supported_scheme,

        "uses_https": uses_https,

        "hostname": hostname,

        "original_hostname": hostname_original,

        "root_domain": root_domain,

        "domain_labels": domain_labels,

        "subdomains": subdomains,

        "is_ip_address": is_ip,

        "port": port,

        "contains_userinfo": contains_userinfo,

        "username_present": username is not None,

        "password_present": password is not None,

        "path": path,

        "decoded_path": decoded_path,

        "path_segments": path_segments,

        "path_encoded": path_has_encoding,

        "query": parsed.query,

        "query_parameters": [
            {"key": key, "value": value}
            for key, value in query_parameters
        ],

        "query_keys": query_keys,

        "query_values": query_values,

        "query_encoded": query_has_encoding,

        "fragment": fragment,

        "url_length": url_length,

        "is_long_url": is_long_url,

        "indicators": indicators,
    }


# ==========================================================
# BATCH ANALYSIS
# ==========================================================

def analyze_multiple_url_structures(urls: list) -> list:
    """Analyze multiple URLs."""

    if not isinstance(urls, list):
        return []

    return [
        analyze_url_structure(url)
        for url in urls
    ]
