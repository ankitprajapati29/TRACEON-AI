"""
TRACEON AI
Phase 3.3 - Advanced Static URL Intelligence Engine

Offline analysis only. This module does not open URLs, execute scripts,
or perform network requests.

Features:
- URL normalization and parsing
- Unicode / IDN / Punycode detection
- Homograph and mixed-script heuristics
- URL entropy analysis
- Base64 / hex / percent encoding detection
- Risky file extension detection
- Suspicious query parameter analysis
- Path-based phishing detection
- IP / port / scheme analysis
- URL shortener detection
- 100+ derived feature flags
- Structured indicators, findings, evidence
"""

import re
import math
import ipaddress
import base64
import binascii
from collections import Counter
from urllib.parse import (
    urlparse,
    unquote,
    parse_qsl,
)

from typing import Any, Dict, List, Optional


# ============================================================
# CONFIGURATION
# ============================================================

MAX_URL_LENGTH = 4096
MAX_DECODE_ROUNDS = 5

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd",
    "cutt.ly", "shorturl.at", "rebrand.ly", "buff.ly",
    "ow.ly", "rb.gy", "soo.gd", "s.id", "lnkd.in",
    "trib.al", "clk.sh", "tiny.cc", "v.gd", "qr.ae",
    "x.co", "youtu.be", "surl.li", "linktr.ee",
}

SUSPICIOUS_PORTS = {
    21, 22, 23, 25, 110, 143, 445, 3389,
    4444, 5555, 6666, 8080, 8081, 8443,
    9000, 9001, 9090, 10000,
}

COMMON_PORTS = {80, 443, 8080, 8443}

SUSPICIOUS_SCHEMES = {
    "javascript", "data", "file", "vbscript",
}

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".msi", ".bat", ".cmd",
    ".com", ".pif", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".ps1", ".hta",
    ".dll", ".cpl", ".jar", ".apk", ".app",
    ".dmg", ".iso", ".zip", ".rar", ".7z",
    ".docm", ".xlsm", ".pptm",
}

HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".msi",
    ".ps1", ".vbs", ".vbe", ".hta", ".dll",
    ".cpl", ".pif", ".jse", ".wsf", ".wsh",
}

SUSPICIOUS_QUERY_KEYS = {
    "password", "passwd", "pwd", "login", "signin",
    "sign-in", "verify", "verification", "otp",
    "token", "auth", "account", "wallet",
    "bank", "card", "creditcard", "payment",
    "session", "credential", "recover", "reset",
    "security", "confirm", "validate", "unlock",
}

SUSPICIOUS_PATH_WORDS = {
    "login", "signin", "sign-in", "verify", "verification",
    "secure", "account", "update", "password", "reset",
    "wallet", "bank", "payment", "billing", "credential",
    "auth", "confirm", "unlock", "recover", "webscr",
    "paypal", "microsoft", "google", "apple", "amazon",
    "facebook", "instagram", "whatsapp", "telegram",
}

URL_CONTROL_PATTERN = re.compile(r"[\x00-\x1f\x7f]")
UNICODE_CONTROL_PATTERN = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
ENCODING_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
DOUBLE_ENCODING_PATTERN = re.compile(r"%25[0-9a-fA-F]{2}", re.I)
HEX_ESCAPE_PATTERN = re.compile(r"(?:\\x[0-9a-f]{2}|&#x[0-9a-f]{2,4};)", re.I)

HEX_HOST_PATTERN = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.I)
NUMERIC_HOST_PATTERN = re.compile(
    r"^(?:\d+|\d+\.\d+|\d+\.\d+\.\d+)$"
)

BASE64_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/])"
    r"[A-Za-z0-9+/]{16,}={0,2}"
    r"(?![A-Za-z0-9+/])"
)

BRAND_KEYWORDS = {
    "paypal", "google", "microsoft", "apple", "amazon",
    "facebook", "instagram", "whatsapp", "telegram",
    "netflix", "linkedin", "github", "binance",
    "coinbase", "steam", "discord", "outlook",
    "icloud", "bank", "paytm", "phonepe", "sbi",
    "hdfc", "icici", "axis", "upi",
}

FEATURE_THRESHOLDS = {
    "url_length": [50, 100, 150, 200, 300, 500, 1000, 2000],
    "hostname_length": [15, 25, 35, 45, 60, 80, 100],
    "path_length": [20, 40, 60, 100, 150, 250],
    "query_length": [20, 50, 100, 200, 400, 800],
    "digit_count": [1, 3, 5, 8, 12, 20],
    "hyphen_count": [1, 2, 3, 4, 6, 8],
    "dot_count": [2, 3, 4, 5, 6, 8],
    "parameter_count": [1, 3, 5, 8, 12, 15, 20],
    "special_char_count": [5, 10, 20, 30, 50, 75, 100],
    "encoded_count": [1, 3, 5, 10, 15, 20, 30],
    "subdomain_count": [1, 2, 3, 4, 5, 6, 8],
    "uppercase_count": [1, 3, 5, 10, 20],
}


# ============================================================
# CORE UTILITIES
# ============================================================

def safe_decode(value: str, rounds: int = MAX_DECODE_ROUNDS) -> str:
    if not isinstance(value, str):
        return ""

    decoded = value

    for _ in range(max(1, rounds)):
        try:
            new_value = unquote(decoded)
        except Exception:
            break

        if new_value == decoded:
            break

        decoded = new_value

    return decoded


def normalize_url_input(url: str) -> str:
    if not isinstance(url, str):
        return ""

    url = url.strip()

    if not url:
        return ""

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url):
            url = "https://" + url

    return url


def extract_hostname(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def is_ip_address(hostname: str) -> bool:
    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def get_ip_version(hostname: str):
    try:
        return ipaddress.ip_address(hostname).version
    except ValueError:
        return None


def is_private_or_special_ip(hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname)
        return (
            ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified
        )
    except ValueError:
        return False


def get_domain_labels(hostname: str) -> List[str]:
    if not hostname:
        return []
    return hostname.rstrip(".").lower().split(".")


def count_digits(value: str) -> int:
    return sum(char.isdigit() for char in value)


def count_special_characters(value: str) -> int:
    return sum(not char.isalnum() for char in value)


def safe_port(parsed_url):
    try:
        return parsed_url.port
    except (ValueError, AttributeError):
        return None


def _unique_list(values: list) -> list:
    return list(dict.fromkeys(values))


def _add_detection(
    indicators: list,
    findings: list,
    evidence: list,
    indicator: str,
    finding_type: str,
    severity: str,
    description: str,
    evidence_data: dict = None,
):
    if indicator not in indicators:
        indicators.append(indicator)

    findings.append({
        "type": finding_type,
        "severity": severity,
        "description": description,
    })

    if evidence_data is not None:
        evidence.append({
            "indicator": indicator,
            **evidence_data,
        })


def _entropy(value: str) -> float:
    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _safe_ascii_domain(hostname: str) -> str:
    try:
        return hostname.encode("idna").decode("ascii").lower()
    except Exception:
        return hostname.lower()


def _safe_unicode_domain(hostname: str) -> str:
    try:
        return hostname.encode("ascii").decode("idna")
    except Exception:
        return hostname


def _decode_base64_candidate(candidate: str) -> Optional[str]:
    try:
        padded = candidate + "=" * ((4 - len(candidate) % 4) % 4)
        decoded = base64.b64decode(padded, validate=False)

        if not decoded:
            return None

        text = decoded.decode("utf-8", errors="ignore")

        if not text.strip():
            return None

        printable = sum(ch.isprintable() for ch in text) / max(len(text), 1)

        if printable < 0.70:
            return None

        return text[:300]
    except Exception:
        return None


def _find_base64_candidates(value: str) -> list:
    results = []

    for match in BASE64_PATTERN.findall(value or ""):
        decoded = _decode_base64_candidate(match)

        if decoded:
            results.append({
                "encoded_sample": match[:120],
                "decoded_sample": decoded,
            })

    return results[:10]


def _feature_flags(metrics: dict) -> dict:
    flags = {}

    for metric_name, thresholds in FEATURE_THRESHOLDS.items():
        value = metrics.get(metric_name, 0)

        for threshold in thresholds:
            flags[f"{metric_name}_ge_{threshold}"] = bool(value >= threshold

            )

    boolean_features = [
        "has_https", "has_http", "has_ip_host", "has_userinfo",
        "has_fragment", "has_query", "has_punycode",
        "has_unicode", "has_percent_encoding", "has_double_encoding",
        "has_base64_candidate", "has_hex_payload", "has_risky_extension",
        "has_high_risk_extension", "has_suspicious_query_key",
        "has_suspicious_path_word", "has_brand_keyword",
        "has_shortener", "has_nonstandard_port",
        "has_suspicious_port", "has_numeric_hostname",
        "has_mixed_script", "has_unicode_controls",
        "has_dotdot_path", "has_repeated_slashes",
        "has_ip_literal", "has_redirect_parameter",
    ]

    for feature in boolean_features:
        flags[feature] = bool(metrics.get(feature, False))

    # Derived combinations
    flags["long_url_and_query"] = (
        metrics.get("url_length", 0) > 200
        and metrics.get("query_length", 0) > 80
    )

    flags["brand_and_suspicious_path"] = (
        metrics.get("has_brand_keyword", False)
        and metrics.get("has_suspicious_path_word", False)
    )

    flags["encoding_and_long_url"] = (
        metrics.get("has_percent_encoding", False)
        and metrics.get("url_length", 0) > 150
    )

    flags["ip_and_nonstandard_port"] = (
        metrics.get("has_ip_host", False)
        and metrics.get("has_nonstandard_port", False)
    )

    flags["userinfo_and_brand"] = (
        metrics.get("has_userinfo", False)
        and metrics.get("has_brand_keyword", False)
    )

    flags["punycode_and_brand"] = (
        metrics.get("has_punycode", False)
        and metrics.get("has_brand_keyword", False)
    )

    flags["suspicious_query_and_path"] = (
        metrics.get("has_suspicious_query_key", False)
        and metrics.get("has_suspicious_path_word", False)
    )

    return flags


# ============================================================
# 1. UNICODE / PUNYCODE / HOSTNAME ANALYSIS
# ============================================================

def analyze_unicode_hostname(hostname: str) -> Dict[str, Any]:
    findings = []
    evidence = []
    indicators = []

    if not hostname:
        return {
            "unicode_detected": False,
            "punycode_detected": False,
            "mixed_character_types": False,
            "decoded_hostname": "",
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence,
        }

    hostname = hostname.lower()
    unicode_chars = [char for char in hostname if ord(char) > 127]
    punycode_detected = "xn--" in hostname
    decoded_hostname = _safe_unicode_domain(hostname)

    latin_present = any("a" <= char.lower() <= "z" for char in hostname)
    non_ascii_letter_present = any(
        char.isalpha() and ord(char) > 127 for char in hostname
    )

    mixed_character_types = latin_present and non_ascii_letter_present

    if unicode_chars:
        _add_detection(
            indicators, findings, evidence,
            "unicode_hostname", "UNICODE_HOSTNAME", "MEDIUM",
            "Unicode characters found in hostname",
            {"characters": sorted(set(unicode_chars)),
             "decoded_hostname": decoded_hostname},
        )

    if punycode_detected:
        _add_detection(
            indicators, findings, evidence,
            "punycode_hostname", "PUNYCODE_HOSTNAME", "LOW",
            "Punycode encoded hostname detected",
            {"hostname": hostname, "decoded_hostname": decoded_hostname},
        )

    if mixed_character_types:
        _add_detection(
            indicators, findings, evidence,
            "mixed_character_hostname", "MIXED_CHARACTER_HOSTNAME", "MEDIUM",
            "Hostname contains mixed Latin and non-Latin letters",
            {"hostname": hostname},
        )

    # Multiple Unicode scripts in a hostname
    scripts = set()

    for char in hostname:
        if ord(char) > 127 and char.isalpha():
            scripts.add("non_latin")

    if len(scripts) > 1:
        _add_detection(
            indicators, findings, evidence,
            "multiple_unicode_scripts", "MULTIPLE_UNICODE_SCRIPTS", "MEDIUM",
            "Hostname appears to contain multiple Unicode script groups",
            {"script_groups": sorted(scripts)},
        )

    return {
        "unicode_detected": bool(unicode_chars),
        "punycode_detected": punycode_detected,
        "mixed_character_types": mixed_character_types,
        "decoded_hostname": decoded_hostname,
        "ascii_hostname": _safe_ascii_domain(hostname),
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 2. HOSTNAME STRUCTURAL ANALYSIS
# ============================================================

def analyze_hostname_patterns(hostname: str) -> Dict[str, Any]:
    findings = []
    evidence = []
    indicators = []

    if not hostname:
        return {
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence,
        }

    hostname = hostname.lower().rstrip(".")
    labels = get_domain_labels(hostname)
    digit_count = count_digits(hostname)
    hyphen_count = hostname.count("-")

    if len(labels) >= 5:
        _add_detection(
            indicators, findings, evidence,
            "excessive_subdomains", "EXCESSIVE_SUBDOMAINS", "LOW",
            "Hostname contains an unusually high number of labels",
            {"label_count": len(labels), "labels": labels},
        )

    if len(hostname) >= 60:
        _add_detection(
            indicators, findings, evidence,
            "long_hostname", "LONG_HOSTNAME", "LOW",
            "Hostname length is unusually large",
            {"hostname_length": len(hostname)},
        )

    if digit_count >= 5:
        _add_detection(
            indicators, findings, evidence,
            "digit_heavy_hostname", "DIGIT_HEAVY_HOSTNAME", "LOW",
            "Hostname contains an unusually high number of digits",
            {"digit_count": digit_count},
        )

    if hyphen_count >= 4:
        _add_detection(
            indicators, findings, evidence,
            "excessive_hyphens", "EXCESSIVE_HYPHENS", "LOW",
            "Hostname contains multiple hyphens",
            {"hyphen_count": hyphen_count},
        )

    long_labels = [label for label in labels if len(label) >= 35]

    if long_labels:
        _add_detection(
            indicators, findings, evidence,
            "long_hostname_label", "LONG_HOSTNAME_LABEL", "LOW",
            "Hostname contains unusually long individual labels",
            {"labels": long_labels},
        )

    invalid_hyphen_labels = [
        label for label in labels
        if label.startswith("-") or label.endswith("-")
    ]

    if invalid_hyphen_labels:
        _add_detection(
            indicators, findings, evidence,
            "invalid_hyphen_placement", "INVALID_HYPHEN_PLACEMENT", "MEDIUM",
            "Hostname label starts or ends with a hyphen",
            {"labels": invalid_hyphen_labels},
        )

    if ".." in hostname:
        _add_detection(
            indicators, findings, evidence,
            "empty_hostname_label", "EMPTY_HOSTNAME_LABEL", "MEDIUM",
            "Hostname contains repeated dot separators",
            {"hostname": hostname},
        )

    if len(labels) >= 7:
        _add_detection(
            indicators, findings, evidence,
            "very_excessive_subdomains", "VERY_EXCESSIVE_SUBDOMAINS", "MEDIUM",
            "Hostname has an unusually large number of components",
            {"label_count": len(labels)},
        )

    return {
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 3. URL OBFUSCATION ANALYSIS
# ============================================================

def analyze_url_obfuscation(url: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []

    if not isinstance(url, str) or not url:
        return {"indicators": indicators, "findings": findings, "evidence": evidence}

    decoded = safe_decode(url)

    if ENCODING_PATTERN.search(url):
        _add_detection(
            indicators, findings, evidence,
            "percent_encoding", "URL_ENCODING", "LOW",
            "Percent-encoded characters detected",
            {"original": url[:300], "decoded": decoded[:300]},
        )

    if DOUBLE_ENCODING_PATTERN.search(url):
        _add_detection(
            indicators, findings, evidence,
            "double_encoding", "DOUBLE_ENCODING", "MEDIUM",
            "Possible multiple encoding layers detected",
            {"original": url[:300], "decoded": decoded[:300]},
        )

    current = url
    decode_rounds = 0

    for _ in range(MAX_DECODE_ROUNDS):
        next_value = unquote(current)

        if next_value == current:
            break

        current = next_value
        decode_rounds += 1

    if decode_rounds >= 3:
        _add_detection(
            indicators, findings, evidence,
            "multi_layer_encoding", "MULTI_LAYER_ENCODING", "MEDIUM",
            "URL contains multiple decoding layers",
            {"decode_rounds": decode_rounds, "decoded_sample": current[:300]},
        )

    if HEX_ESCAPE_PATTERN.search(url):
        _add_detection(
            indicators, findings, evidence,
            "hex_escape_pattern", "HEX_ESCAPE_PATTERN", "LOW",
            "Hex escape pattern detected",
            {"matched_sample": url[:300]},
        )

    if UNICODE_CONTROL_PATTERN.search(url):
        _add_detection(
            indicators, findings, evidence,
            "unicode_control_characters", "UNICODE_CONTROL_CHARACTERS", "MEDIUM",
            "Invisible or directional Unicode control characters detected",
            {},
        )

    return {
        "decoded_url": decoded[:1000],
        "decode_rounds": decode_rounds,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 4. IP URL ANALYSIS
# ============================================================

def analyze_ip_url(hostname: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []

    if not is_ip_address(hostname):
        return {
            "is_ip_url": False,
            "ip_version": None,
            "is_private_or_special": False,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence,
        }

    ip = ipaddress.ip_address(hostname)

    _add_detection(
        indicators, findings, evidence,
        "ip_based_url", "IP_BASED_URL", "LOW",
        "URL uses a direct IP address instead of a hostname",
        {"ip_address": str(ip), "ip_version": ip.version},
    )

    special_ip = is_private_or_special_ip(hostname)

    if special_ip:
        _add_detection(
            indicators, findings, evidence,
            "private_or_special_ip", "PRIVATE_OR_SPECIAL_IP", "LOW",
            "IP belongs to a private, reserved, or special range",
            {
                "ip_address": str(ip),
                "is_private": ip.is_private,
                "is_loopback": ip.is_loopback,
                "is_link_local": ip.is_link_local,
                "is_reserved": ip.is_reserved,
                "is_multicast": ip.is_multicast,
                "is_unspecified": ip.is_unspecified,
            },
        )

    return {
        "is_ip_url": True,
        "ip_version": ip.version,
        "is_private_or_special": special_ip,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 5. SHORTENER ANALYSIS
# ============================================================

def analyze_url_shortener(hostname: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []

    if not hostname:
        return {
            "is_shortened_url": False,
            "shortener": None,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence,
        }

    hostname = hostname.lower().strip().rstrip(".")

    matched = next(
        (
            domain for domain in KNOWN_SHORTENERS
            if hostname == domain or hostname.endswith("." + domain)
        ),
        None,
    )

    if matched:
        _add_detection(
            indicators, findings, evidence,
            "known_url_shortener", "KNOWN_URL_SHORTENER", "LOW",
            "URL uses a recognized URL shortening service",
            {"hostname": hostname, "shortener_domain": matched},
        )

    return {
        "is_shortened_url": bool(matched),
        "shortener": matched,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 6. PORT ANALYSIS
# ============================================================

def analyze_url_port(parsed_url) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []
    port = safe_port(parsed_url)

    if port is None:
        return {
            "port": None,
            "port_specified": False,
            "is_common_port": True,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence,
        }

    evidence.append({"indicator": "explicit_port", "port": port})

    if port not in COMMON_PORTS:
        _add_detection(
            indicators, findings, evidence,
            "non_standard_port", "NON_STANDARD_PORT", "LOW",
            "URL uses a port outside common web ports",
            {"port": port},
        )

    if port in SUSPICIOUS_PORTS:
        _add_detection(
            indicators, findings, evidence,
            "suspicious_port", "SUSPICIOUS_PORT", "MEDIUM",
            "URL uses a port associated with services that may warrant review",
            {"port": port},
        )

    return {
        "port": port,
        "port_specified": True,
        "is_common_port": port in COMMON_PORTS,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 7. SCHEME ANALYSIS
# ============================================================

def analyze_url_scheme(parsed_url) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []
    scheme = (parsed_url.scheme or "").lower()

    if not scheme:
        return {
            "scheme": "",
            "is_suspicious_scheme": False,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence,
        }

    if scheme in SUSPICIOUS_SCHEMES:
        _add_detection(
            indicators, findings, evidence,
            "suspicious_url_scheme", "SUSPICIOUS_URL_SCHEME", "HIGH",
            "URL uses a non-standard or potentially dangerous scheme",
            {"scheme": scheme},
        )
    elif scheme not in {"http", "https"}:
        _add_detection(
            indicators, findings, evidence,
            "unusual_url_scheme", "UNUSUAL_URL_SCHEME", "MEDIUM",
            "URL uses a non-web scheme",
            {"scheme": scheme},
        )

    return {
        "scheme": scheme,
        "is_suspicious_scheme": scheme in SUSPICIOUS_SCHEMES,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 8. URL COMPLEXITY
# ============================================================

def analyze_url_complexity(url: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []

    if not isinstance(url, str):
        url = ""

    length = len(url)
    special_count = count_special_characters(url)
    parameter_count = url.count("&")
    encoded_count = len(ENCODING_PATTERN.findall(url))

    if length > 200:
        _add_detection(
            indicators, findings, evidence,
            "long_url", "LONG_URL", "LOW",
            "URL length is unusually large",
            {"url_length": length},
        )

    if length > 1000:
        _add_detection(
            indicators, findings, evidence,
            "very_long_url", "VERY_LONG_URL", "MEDIUM",
            "URL is exceptionally long",
            {"url_length": length},
        )

    if special_count >= 50:
        _add_detection(
            indicators, findings, evidence,
            "high_special_character_density",
            "HIGH_SPECIAL_CHARACTER_DENSITY", "LOW",
            "URL contains an unusually high number of special characters",
            {"special_character_count": special_count, "url_length": length},
        )

    if parameter_count >= 15:
        _add_detection(
            indicators, findings, evidence,
            "excessive_query_parameters", "EXCESSIVE_QUERY_PARAMETERS", "LOW",
            "URL contains many query separators",
            {"parameter_separator_count": parameter_count},
        )

    if encoded_count >= 20:
        _add_detection(
            indicators, findings, evidence,
            "excessive_encoding_density", "EXCESSIVE_ENCODING_DENSITY", "LOW",
            "URL contains a large number of percent-encoded elements",
            {"encoded_element_count": encoded_count},
        )

    return {
        "url_length": length,
        "special_character_count": special_count,
        "parameter_separator_count": parameter_count,
        "encoded_element_count": encoded_count,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 9. NUMERIC / OBFUSCATED HOSTNAME
# ============================================================

def analyze_numeric_hostname(hostname: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []

    if not hostname:
        return {
            "numeric_hostname_detected": False,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence,
        }

    hostname = hostname.lower().strip()

    if HEX_HOST_PATTERN.fullmatch(hostname):
        _add_detection(
            indicators, findings, evidence,
            "numeric_or_hex_hostname", "NUMERIC_OR_HEX_HOSTNAME", "MEDIUM",
            "Hostname is represented in a numeric or hexadecimal form",
            {"hostname": hostname},
        )
    elif NUMERIC_HOST_PATTERN.fullmatch(hostname):
        _add_detection(
            indicators, findings, evidence,
            "numeric_hostname", "NUMERIC_HOSTNAME", "LOW",
            "Hostname contains an unusual numeric representation",
            {"hostname": hostname},
        )

    return {
        "numeric_hostname_detected": bool(indicators),
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 10. ENTROPY ANALYSIS
# ============================================================

def analyze_entropy(url: str, hostname: str, path: str, query: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []

    url_entropy = _entropy(url)
    hostname_entropy = _entropy(hostname)
    path_entropy = _entropy(path)
    query_entropy = _entropy(query)

    values = {
        "url_entropy": round(url_entropy, 4),
        "hostname_entropy": round(hostname_entropy, 4),
        "path_entropy": round(path_entropy, 4),
        "query_entropy": round(query_entropy, 4),
    }

    if hostname_entropy >= 3.8 and len(hostname) >= 15:
        _add_detection(
            indicators, findings, evidence,
            "high_hostname_entropy", "HIGH_HOSTNAME_ENTROPY", "LOW",
            "Hostname has elevated character entropy",
            {"hostname": hostname, "entropy": values["hostname_entropy"]},
        )

    if path_entropy >= 4.0 and len(path) >= 25:
        _add_detection(
            indicators, findings, evidence,
            "high_path_entropy", "HIGH_PATH_ENTROPY", "LOW",
            "URL path has elevated character entropy",
            {"path_sample": path[:200], "entropy": values["path_entropy"]},
        )

    if query_entropy >= 4.0 and len(query) >= 30 and not (hostname == "youtube.com" or hostname.endswith(".youtube.com")):
        _add_detection(
            indicators, findings, evidence,
            "high_query_entropy", "HIGH_QUERY_ENTROPY", "LOW",
            "Query string has elevated character entropy",
            {"query_sample": query[:200], "entropy": values["query_entropy"]},
        )

    return {
        **values,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 11. BASE64 ANALYSIS
# ============================================================

def analyze_base64_payloads(url: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []
    candidates = _find_base64_candidates(url)

    if candidates:
        _add_detection(
            indicators, findings, evidence,
            "base64_payload_candidate", "BASE64_PAYLOAD_CANDIDATE", "LOW",
            "URL contains one or more Base64-like decoded text candidates",
            {"candidate_count": len(candidates), "candidates": candidates},
        )

    return {
        "base64_detected": bool(candidates),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 12. HEX PAYLOAD ANALYSIS
# ============================================================

def analyze_hex_payloads(url: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []

    hex_candidates = re.findall(
        r"(?<![0-9a-f])(?:0x)?[0-9a-f]{16,}(?![0-9a-f])",
        url or "",
        re.I,
    )

    hex_candidates = list(dict.fromkeys(hex_candidates))[:10]

    if hex_candidates:
        _add_detection(
            indicators, findings, evidence,
            "hex_payload_candidate", "HEX_PAYLOAD_CANDIDATE", "LOW",
            "URL contains long hexadecimal-like payloads",
            {"candidates": hex_candidates},
        )

    return {
        "hex_detected": bool(hex_candidates),
        "candidates": hex_candidates,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 13. RISKY FILE EXTENSION ANALYSIS
# ============================================================

def analyze_risky_extensions(url: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []
    decoded_url = safe_decode(url).lower()

    parsed = urlparse(decoded_url)
    path = parsed.path.lower()

    extension_match = re.search(r"\.([a-z0-9]{1,10})$", path)
    extension = "." + extension_match.group(1) if extension_match else None

    if extension and extension in RISKY_EXTENSIONS:
        severity = "MEDIUM"

        if extension in HIGH_RISK_EXTENSIONS:
            severity = "HIGH"

        _add_detection(
            indicators, findings, evidence,
            "risky_file_extension", "RISKY_FILE_EXTENSION", severity,
            "URL path ends with a file extension that may carry executable or risky content",
            {"extension": extension, "path": path[:300]},
        )

    return {
        "extension": extension,
        "risky_extension_detected": bool(extension in RISKY_EXTENSIONS) if extension else False,
        "high_risk_extension": bool(extension in HIGH_RISK_EXTENSIONS) if extension else False,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 14. QUERY PARAMETER ANALYSIS
# ============================================================

def analyze_suspicious_query(url: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []
    parsed = urlparse(url)

    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    suspicious_keys = []
    redirect_keys = []
    suspicious_values = []

    redirect_names = {
        "redirect", "redirect_url", "redirect_uri", "return",
        "return_url", "next", "continue", "url", "target",
        "destination", "dest", "goto", "callback", "link",
    }

    for key, value in query_items:
        key_lower = key.lower()
        value_lower = value.lower()

        if any(word in key_lower for word in SUSPICIOUS_QUERY_KEYS):
            suspicious_keys.append(key)

        if key_lower in redirect_names:
            redirect_keys.append(key)

        if re.search(r"(https?://|www\.)", value_lower):
            suspicious_values.append({
                "key": key,
                "value_sample": value[:200],
            })

    if suspicious_keys:
        _add_detection(
            indicators, findings, evidence,
            "suspicious_query_key", "SUSPICIOUS_QUERY_KEY", "LOW",
            "Query contains parameter names commonly associated with sensitive workflows",
            {"keys": suspicious_keys[:20]},
        )

    if redirect_keys:
        _add_detection(
            indicators, findings, evidence,
            "redirect_parameter", "REDIRECT_PARAMETER", "LOW",
            "Query contains a redirect or destination parameter",
            {"keys": redirect_keys[:20]},
        )

    if suspicious_values:
        _add_detection(
            indicators, findings, evidence,
            "url_in_query_value", "URL_IN_QUERY_VALUE", "LOW",
            "Query parameter values contain URL-like destinations",
            {"values": suspicious_values[:10]},
        )

    return {
        "parameter_count": len(query_items),
        "suspicious_keys": suspicious_keys,
        "redirect_parameters": redirect_keys,
        "url_like_values": suspicious_values,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 15. PATH PHISHING ANALYSIS
# ============================================================

def analyze_path_phishing(url: str) -> Dict[str, Any]:
    indicators, findings, evidence = [], [], []
    parsed = urlparse(safe_decode(url))

    path = parsed.path.lower()
    tokens = re.split(r"[/_.\-]+", path)
    detected_words = sorted(set(tokens) & SUSPICIOUS_PATH_WORDS)

    brand_words = sorted(
        brand for brand in BRAND_KEYWORDS
        if brand in path
    )

    repeated_slashes = "//" in path
    traversal = "../" in path or "..\\" in path

    if detected_words:
        _add_detection(
            indicators, findings, evidence,
            "suspicious_path_words", "SUSPICIOUS_PATH_WORDS", "LOW",
            "Path contains words frequently used in account or credential workflows",
            {"matched_words": detected_words, "path_sample": path[:300]},
        )

    if brand_words:
        _add_detection(
            indicators, findings, evidence,
            "brand_keyword_in_path", "BRAND_KEYWORD_IN_PATH", "LOW",
            "Path contains brand-related terms",
            {"brands_or_keywords": brand_words, "path_sample": path[:300]},
        )

    if repeated_slashes:
        _add_detection(
            indicators, findings, evidence,
            "repeated_path_slashes", "REPEATED_PATH_SLASHES", "LOW",
            "Path contains repeated slash separators",
            {"path": path[:300]},
        )

    if traversal:
        _add_detection(
            indicators, findings, evidence,
            "path_traversal_pattern", "PATH_TRAVERSAL_PATTERN", "MEDIUM",
            "Path contains traversal-like components",
            {"path": path[:300]},
        )

    return {
        "path": path,
        "matched_words": detected_words,
        "brand_keywords": brand_words,
        "repeated_slashes": repeated_slashes,
        "traversal_pattern": traversal,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
    }


# ============================================================
# 16. FEATURE EXTRACTION - 100+ DERIVED FEATURES
# ============================================================

def extract_static_features(url: str, parsed_url=None) -> Dict[str, Any]:
    if parsed_url is None:
        parsed_url = urlparse(url)

    hostname = parsed_url.hostname or ""
    path = parsed_url.path or ""
    query = parsed_url.query or ""
    fragment = parsed_url.fragment or ""
    labels = get_domain_labels(hostname)

    query_items = parse_qsl(query, keep_blank_values=True)
    decoded = safe_decode(url)

    metrics = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "digit_count": count_digits(url),
        "hyphen_count": url.count("-"),
        "dot_count": url.count("."),
        "parameter_count": len(query_items),
        "special_char_count": count_special_characters(url),
        "encoded_count": len(ENCODING_PATTERN.findall(url)),
        "subdomain_count": max(0, len(labels) - 2),
        "uppercase_count": sum(ch.isupper() for ch in url),

        "has_https": parsed_url.scheme.lower() == "https",
        "has_http": parsed_url.scheme.lower() == "http",
        "has_ip_host": is_ip_address(hostname),
        "has_userinfo": bool(parsed_url.username or parsed_url.password),
        "has_fragment": bool(fragment),
        "has_query": bool(query),
        "has_punycode": "xn--" in hostname.lower(),
        "has_unicode": any(ord(ch) > 127 for ch in hostname),
        "has_percent_encoding": bool(ENCODING_PATTERN.search(url)),
        "has_double_encoding": bool(DOUBLE_ENCODING_PATTERN.search(url)),
        "has_base64_candidate": bool(_find_base64_candidates(url)),
        "has_hex_payload": bool(re.search(r"[0-9a-f]{16,}", url, re.I)),
        "has_risky_extension": bool(
            re.search(r"\.(?:exe|scr|msi|bat|cmd|ps1|vbs|dll|apk|jar)(?:$|[?#])", decoded, re.I)
        ),
        "has_high_risk_extension": bool(
            re.search(r"\.(?:exe|scr|msi|bat|cmd|ps1|vbs|dll|hta)(?:$|[?#])", decoded, re.I)
        ),
        "has_suspicious_query_key": False,
        "has_suspicious_path_word": False,
        "has_brand_keyword": any(brand in url.lower() for brand in BRAND_KEYWORDS),
        "has_shortener": hostname.lower() in KNOWN_SHORTENERS,
        "has_nonstandard_port": False,
        "has_suspicious_port": False,
        "has_numeric_hostname": bool(NUMERIC_HOST_PATTERN.fullmatch(hostname)),
        "has_mixed_script": (
            any("a" <= ch.lower() <= "z" for ch in hostname)
            and any(ch.isalpha() and ord(ch) > 127 for ch in hostname)
        ),
        "has_unicode_controls": bool(UNICODE_CONTROL_PATTERN.search(url)),
        "has_dotdot_path": "../" in path or "..\\" in path,
        "has_repeated_slashes": "//" in path,
        "has_ip_literal": is_ip_address(hostname),
        "has_redirect_parameter": False,
    }

    query_analysis = analyze_suspicious_query(url)
    path_analysis = analyze_path_phishing(url)
    port_analysis = analyze_url_port(parsed_url)

    metrics["has_suspicious_query_key"] = bool(query_analysis["suspicious_keys"])
    metrics["has_redirect_parameter"] = bool(query_analysis["redirect_parameters"])
    metrics["has_suspicious_path_word"] = bool(path_analysis["matched_words"])

    port = safe_port(parsed_url)

    if port is not None:
        metrics["has_nonstandard_port"] = port not in COMMON_PORTS
        metrics["has_suspicious_port"] = port in SUSPICIOUS_PORTS

    feature_flags = _feature_flags(metrics)

    # Add individual character-presence features
    for char in "abcdefghijklmnopqrstuvwxyz":
        feature_flags[f"contains_letter_{char}"] = char in url.lower()

    for digit in "0123456789":
        feature_flags[f"contains_digit_{digit}"] = digit in url

    for char, name in [
        ("@", "at_sign"),
        ("-", "hyphen"),
        (".", "dot"),
        ("_", "underscore"),
        ("%", "percent"),
        ("=", "equals"),
        ("&", "ampersand"),
        ("?", "question"),
        ("#", "hash"),
        ("/", "slash"),
        ("\\", "backslash"),
        ("+", "plus"),
    ]:
        feature_flags[f"contains_{name}"] = char in url

    # More component-derived flags
    for name, value in {
        "hostname_has_digit": any(ch.isdigit() for ch in hostname),
        "hostname_has_hyphen": "-" in hostname,
        "hostname_has_underscore": "_" in hostname,
        "path_has_digit": any(ch.isdigit() for ch in path),
        "query_has_digit": any(ch.isdigit() for ch in query),
        "fragment_has_digit": any(ch.isdigit() for ch in fragment),
        "hostname_is_long": len(hostname) >= 40,
        "path_is_long": len(path) >= 100,
        "query_is_long": len(query) >= 100,
        "many_query_parameters": len(query_items) >= 10,
        "contains_encoded_separator": bool(re.search(r"%2f|%5c", url, re.I)),
        "contains_encoded_dot": bool(re.search(r"%2e", url, re.I)),
        "contains_encoded_at": bool(re.search(r"%40", url, re.I)),
        "contains_encoded_colon": bool(re.search(r"%3a", url, re.I)),
        "contains_encoded_question": bool(re.search(r"%3f", url, re.I)),
        "contains_encoded_ampersand": bool(re.search(r"%26", url, re.I)),
        "contains_encoded_equals": bool(re.search(r"%3d", url, re.I)),
        "contains_html_entities": bool(re.search(r"&#x?[0-9a-f]+;", url, re.I)),
        "contains_backslash": "\\" in url,
        "contains_multiple_at_signs": url.count("@") > 1,
        "contains_multiple_question_marks": url.count("?") > 1,
        "contains_multiple_hash_marks": url.count("#") > 1,
        "contains_double_dot": ".." in url,
        "contains_triple_slash": "///" in url,
        "contains_localhost_word": "localhost" in hostname,
        "contains_ip_address": is_ip_address(hostname),
        "contains_url_in_query": bool(query_analysis["url_like_values"]),
        "contains_sensitive_parameter": bool(query_analysis["suspicious_keys"]),
        "contains_redirect_parameter": bool(query_analysis["redirect_parameters"]),
        "contains_brand_path": bool(path_analysis["brand_keywords"]),
        "contains_phishing_path_word": bool(path_analysis["matched_words"]),
        "contains_risky_download": bool(
            re.search(r"\.(exe|msi|bat|cmd|ps1|vbs|scr)(?:$|[?#])", url, re.I)
        ),
    }.items():
        feature_flags[name] = bool(value)

    # This is a count of extracted feature keys, not a maliciousness score.
    return {
        "feature_count": len(feature_flags),
        "features": feature_flags,
        "metrics": metrics,
        "query_analysis": query_analysis,
        "path_analysis": path_analysis,
        "port_analysis": port_analysis,
    }


# ============================================================
# MODULE RESULT COLLECTION
# ============================================================

def _collect_module_result(
    modules: Dict[str, Any],
    module_name: str,
    module_data: Dict[str, Any],
    indicators: list,
    findings: list,
    evidence: list,
):
    modules[module_name] = module_data

    if not isinstance(module_data, dict):
        return

    for indicator in module_data.get("indicators", []):
        if indicator not in indicators:
            indicators.append(indicator)

    for finding in module_data.get("findings", []):
        if not isinstance(finding, dict):
            continue

        findings.append({
            **finding,
            "module": module_name,
        })

    for item in module_data.get("evidence", []):
        if not isinstance(item, dict):
            continue

        evidence.append({
            "module": module_name,
            **item,
        })


def _deduplicate_findings(findings: list) -> list:
    unique_findings = []
    seen = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        key = (
            finding.get("type"),
            finding.get("module"),
            finding.get("description"),
            )

        if key not in seen:
            seen.add(key)
            unique_findings.append(finding)

    return unique_findings


# ============================================================
# MAIN ADVANCED URL ANALYZER
# ============================================================

def analyze_advanced_url(url: str) -> Dict[str, Any]:
    result = {
        "success": False,
        "url": url if isinstance(url, str) else "",
        "normalized_url": "",
        "hostname": "",
        "analysis_type": "advanced_static_url_analysis",
        "advanced_analysis_detected": False,
        "pattern_count": 0,
        "feature_count": 0,
        "indicators": [],
        "findings": [],
        "evidence": [],
        "modules": {},
        "static_features": {},
    }

    # Validation
    if not isinstance(url, str) or not url.strip():
        result["error"] = "URL must be a non-empty string"
        return result

    url = url.strip()

    if len(url) > MAX_URL_LENGTH:
        result["error"] = "URL exceeds maximum allowed length"
        return result

    if URL_CONTROL_PATTERN.search(url):
        result["error"] = "URL contains control characters"
        return result

    normalized_url = normalize_url_input(url)

    try:
        parsed = urlparse(normalized_url)
        hostname = parsed.hostname or ""

        if not hostname:
            result["error"] = "Unable to extract hostname"
            return result

        try:
            parsed.port
        except ValueError:
            result["error"] = "Invalid port"
            return result

    except Exception as exc:
        result["error"] = f"URL parsing failed: {str(exc)}"
        return result

    result["success"] = True
    result["normalized_url"] = normalized_url
    result["hostname"] = hostname

    modules = {}
    indicators = []
    findings = []
    evidence = []

    # Existing modules preserved
    module_outputs = [
        ("unicode_hostname", analyze_unicode_hostname(hostname)),
        ("hostname_patterns", analyze_hostname_patterns(hostname)),
        ("url_obfuscation", analyze_url_obfuscation(normalized_url)),
        ("ip_analysis", analyze_ip_url(hostname)),
        ("url_shortener", analyze_url_shortener(hostname)),
        ("port_analysis", analyze_url_port(parsed)),
        ("scheme_analysis", analyze_url_scheme(parsed)),
        ("url_complexity", analyze_url_complexity(normalized_url)),
        ("numeric_hostname", analyze_numeric_hostname(hostname)),

        # New analysis modules
        ("entropy_analysis", analyze_entropy(
            normalized_url, hostname, parsed.path or "", parsed.query or ""
        )),
        ("base64_analysis", analyze_base64_payloads(normalized_url)),
        ("hex_analysis", analyze_hex_payloads(normalized_url)),
        ("risky_extensions", analyze_risky_extensions(normalized_url)),
        ("query_analysis", analyze_suspicious_query(normalized_url)),
        ("path_analysis", analyze_path_phishing(normalized_url)),
    ]

    for module_name, module_data in module_outputs:
        _collect_module_result(
            modules,
            module_name,
            module_data,
            indicators,
            findings,
            evidence,
        )

    # Static feature extraction
    feature_result = extract_static_features(normalized_url, parsed)

    result["static_features"] = feature_result
    result["feature_count"] = feature_result.get("feature_count", 0)

    # Feature summary is not a risk verdict.
    feature_summary = feature_result.get("metrics", {})

    # Deduplicate
    unique_indicators = _unique_list(indicators)
    unique_findings = _deduplicate_findings(findings)

    result.update({
        "advanced_analysis_detected": bool(unique_indicators),
        "pattern_count": len(unique_indicators),
        "indicators": unique_indicators,
        "findings": unique_findings,
        "evidence": evidence,
        "modules": modules,
        "feature_metrics": feature_summary,
        "analysis_note": (
            "Advanced static URL analysis completed. "
            "No network request was made and no website content was fetched. "
            "This module does not independently declare a URL malicious."
        ),
    })

    return result


# ============================================================
# BATCH ANALYSIS
# ============================================================

def analyze_multiple_advanced_urls(urls: list) -> list:
    if not isinstance(urls, list):
        return []

    return [
        analyze_advanced_url(url)
        for url in urls
    ]