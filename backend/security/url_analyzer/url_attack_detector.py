"""
SAFETRACE AI
Phase 3.2 — Advanced URL Attack Pattern & Threat Indicator Analyzer

Static analysis only:
- No HTTP requests
- No URL opening
- No payload execution
- No independent malicious verdict

Compatible interface:
    analyze_url_attack_patterns(url)
    analyze_multiple_url_attack_patterns(urls)
"""

import re
import ipaddress
from urllib.parse import urlparse, parse_qsl, unquote


# ============================================================
# CONFIGURATION
# ============================================================

MAX_URL_LENGTH = 4096
MAX_DECODE_ROUNDS = 8
MAX_EVIDENCE_LENGTH = 300

REDIRECT_PARAMETERS = {
    "redirect", "redirect_url", "redirect_uri",
    "url", "next", "next_url", "return", "return_url",
    "continue", "dest", "destination", "goto",
    "target", "link", "out", "view", "callback",
    "forward", "forward_url", "success_url",
    "login_url", "logout_url", "to", "uri",
    "r", "redir", "redirectto", "returnto",
}

SUSPICIOUS_FILE_EXTENSIONS = {
    ".exe", ".msi", ".bat", ".cmd", ".scr",
    ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".jar", ".apk", ".hta", ".dll", ".sys",
    ".iso", ".img", ".zip", ".rar", ".7z",
    ".docm", ".xlsm", ".pptm", ".com", ".pif",
    ".reg", ".wsf", ".wsh", ".sh", ".php",
}

SENSITIVE_PATH_KEYWORDS = {
    "login", "signin", "sign-in", "verify",
    "verification", "secure", "account", "password",
    "credential", "wallet", "banking", "payment",
    "update", "authenticate", "auth", "otp",
    "recovery", "reset", "confirm", "validation",
    "identity", "session", "billing", "invoice",
}

PHISHING_KEYWORDS = {
    "verify", "verification", "account", "login",
    "signin", "password", "secure", "security",
    "suspended", "unlock", "confirm", "validate",
    "recovery", "reset", "urgent", "billing",
    "payment", "wallet", "support",
    "identity", "credential", "authentication",
    "limited", "restricted", "alert", "warning",
    "expired", "locked", "restore", "claim",
    "bonus", "reward", "prize", "refund",
}

SUSPICIOUS_QUERY_KEYWORDS = {
    "token", "session", "auth", "authorization",
    "password", "passwd", "credential", "otp",
    "code", "verify", "verification", "key",
    "access_token", "refresh_token", "secret",
    "identity", "login", "email",
}

SUSPICIOUS_TLDS = {
    ".zip", ".mov", ".click", ".top", ".xyz",
    ".work", ".rest", ".gq", ".tk", ".ml",
    ".cf", ".ga", ".quest", ".cam",
}

KNOWN_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "is.gd", "cutt.ly", "shorturl.at", "rebrand.ly",
    "rb.gy", "ow.ly", "buff.ly", "lnkd.in",
}

HIGH_RISK_KEYWORDS = {
    "phishing", "malware", "exploit", "steal",
    "credential", "password", "wallet",
    "otp", "token", "fake", "spoof", "hijack",
    "attack", "fraud", "virus", "ransomware",
}

# Basic Unicode lookalike mappings
HOMOGLYPH_MAP = str.maketrans({
    "\u0430": "a",  # Cyrillic
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0445": "x",
    "\u0443": "y",
    "\u0456": "i",
    "\u03bf": "o",  # Greek
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03c1": "p",
    "\u03ba": "k",
    "\u03c4": "t",
})


# ============================================================
# PATTERNS
# ============================================================

ENCODED_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")

DOUBLE_ENCODING_PATTERN = re.compile(
    r"%25[0-9a-fA-F]{2}",
    re.IGNORECASE,
)

TRAVERSAL_PATTERN = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|/|%5c|\\))",
    re.IGNORECASE,
)

TRAVERSAL_EXTENDED_PATTERN = re.compile(
    r"(?:"
    r"\.\.(?:/|\\)"
    r"|%2e%2e(?:%2f|%5c|/|\\)"
    r"|%252e%252e"
    r"|\.\.%2e(?:/|\\)"
    r"|%2e\.(?:/|\\)"
    r")",
    re.IGNORECASE,
)

HEX_PATTERN = re.compile(
    r"\b0x[0-9a-f]{4,}\b",
    re.IGNORECASE,
)

JAVASCRIPT_PATTERN = re.compile(
    r"javascript\s*:",
    re.IGNORECASE,
)

DATA_URI_PATTERN = re.compile(
    r"data\s*:",
    re.IGNORECASE,
)

HTML_PAYLOAD_PATTERN = re.compile(
    r"<\s*(?:script|iframe|object|embed|svg|form|meta|link)\b",
    re.IGNORECASE,
)

SCRIPT_EVENT_PATTERN = re.compile(
    r"\bon[a-z]{3,20}\s*=",
    re.IGNORECASE,
)

SUSPICIOUS_COMMAND_PATTERN = re.compile(
    r"\b(?:cmd(?:\.exe)?|powershell|wscript|cscript|bash|curl|wget|certutil|mshta)\b",
    re.IGNORECASE,
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    re.IGNORECASE,
)

IPV4_PATTERN = re.compile(
    r"(?:\d{1,3}\.){3}\d{1,3}"
)

MULTIPLE_SEPARATOR_PATTERN = re.compile(
    r"(?:%00|%09|%0a|%0d|\\x00|\\u0000)",
    re.IGNORECASE,
)

URL_SCHEME_PATTERN = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9+.-]*:"
)

DANGEROUS_SCHEME_PATTERN = re.compile(
    r"^(?:javascript|data|vbscript|file):",
    re.IGNORECASE,
)


# ============================================================
# UTILITIES
# ============================================================

def safe_decode(value: str, max_rounds: int = MAX_DECODE_ROUNDS) -> str:
    """Decode URL-encoded content a bounded number of times."""

    if not isinstance(value, str):
        return ""

    decoded = value

    for _ in range(max_rounds):
        try:
            new_value = unquote(decoded)
        except Exception:
            break

        if new_value == decoded:
            break

        decoded = new_value

    return decoded


def normalize_url_input(url: str) -> str:
    """Add HTTPS if the input has no scheme."""

    value = url.strip()

    if not URL_SCHEME_PATTERN.match(value):
        value = "https://" + value

    return value


def extract_url_host(url: str) -> str:
    """Safely extract hostname."""

    try:
        return (urlparse(url).hostname or "").lower()
    except (ValueError, TypeError):
        return ""


def is_external_redirect(value: str, original_host: str) -> bool:
    """Check whether redirect value points to another host."""

    if not value:
        return False

    decoded = safe_decode(value).strip()

    try:
        if decoded.startswith("//"):
            target = urlparse("https:" + decoded)
        else:
            target = urlparse(decoded)

        target_host = (target.hostname or "").lower()

        if not target_host:
            return False

        return target_host != (original_host or "").lower()

    except (ValueError, TypeError):
        return False


def find_suspicious_extensions(path: str) -> list:
    """Detect suspicious file extensions."""

    if not path:
        return []

    decoded_path = safe_decode(path).lower()
    matches = []

    for ext in SUSPICIOUS_FILE_EXTENSIONS:
        if decoded_path.endswith(ext):
            matches.append(ext)

    return sorted(matches)


def detect_hex_obfuscation(value: str) -> bool:
    return bool(value and HEX_PATTERN.search(value))


def tokenize_path(path: str) -> set:
    decoded = safe_decode(path).lower()

    return {
        token
        for token in re.split(r"[/._\\\-]+", decoded)
        if token
    }


def contains_keyword(text: str, keyword: str) -> bool:
    """Match keyword boundaries without matching unrelated substrings."""

    return bool(
        re.search(
            r"(?<![a-z0-9])"
            + re.escape(keyword)
            + r"(?![a-z0-9])",
            text,
            re.IGNORECASE,
        )
    )


def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except (ValueError, TypeError):
        return False


def is_private_or_special_ip(hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
        )
    except (ValueError, TypeError):
        return False


def get_hostname_labels(hostname: str) -> list:
    return [
        label
        for label in hostname.lower().split(".")
        if label
    ]


def has_double_extension(path: str) -> bool:
    decoded = safe_decode(path).lower()
    filename = decoded.rsplit("/", 1)[-1]

    parts = filename.split(".")

    if len(parts) < 3:
        return False

    return (
        parts[-1] in {
            "exe", "msi", "bat", "cmd", "scr",
            "ps1", "vbs", "js", "jse", "hta",
            "dll", "apk", "jar", "com", "pif",
        }
        and parts[-2] in {
            "pdf", "doc", "docx", "xls", "xlsx",
            "jpg", "jpeg", "png", "txt", "zip",
        }
    )


# ============================================================
# CENTRAL DETECTION
# ============================================================

def add_detection(
    indicators: list,
    findings: list,
    evidence: list,
    indicator: str,
    finding_type: str,
    severity: str,
    description: str,
    evidence_data: dict = None,
    confidence: int = 80,
):
    """Centralized detection registration."""

    if indicator not in indicators:
        indicators.append(indicator)

    finding = {
        "type": finding_type,
        "indicator": indicator,
        "severity": severity,
        "description": description,
        "confidence": confidence,
    }

    findings.append(finding)

    if evidence_data is not None:
        evidence.append({
            "indicator": indicator,
            "type": finding_type,
            **evidence_data,
        })


# ============================================================
# MAIN ANALYZER
# ============================================================

def analyze_url_attack_patterns(url: str) -> dict:
    """Perform static advanced URL attack-pattern analysis."""

    # --------------------------------------------------------
    # INPUT VALIDATION
    # --------------------------------------------------------

    if not isinstance(url, str) or not url.strip():
        return {
            "success": False,
            "error": "URL must be a non-empty string",
        }

    original_url = url.strip()

    if len(original_url) > MAX_URL_LENGTH:
        return {
            "success": False,
            "url": original_url[:MAX_URL_LENGTH],
            "error": "URL exceeds maximum analysis length",
        }

    if re.search(r"[\x00-\x1f\x7f]", original_url):
        return {
            "success": False,
            "url": original_url,
            "error": "URL contains control characters",
        }

    normalized_url = normalize_url_input(original_url)

    try:
        parsed = urlparse(normalized_url)

        hostname = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        query = parsed.query or ""
        fragment = parsed.fragment or ""

        query_parameters = parse_qsl(
            query,
            keep_blank_values=True,
        )

    except (ValueError, TypeError):
        return {
            "success": False,
            "url": original_url,
            "error": "Malformed URL",
        }

    decoded_path = safe_decode(path)
    decoded_query = safe_decode(query)
    decoded_url = safe_decode(normalized_url)

    # --------------------------------------------------------
    # RESULT COLLECTION
    # --------------------------------------------------------

    indicators = []
    findings = []
    evidence = []

    # --------------------------------------------------------
    # 1. PATH TRAVERSAL
    # --------------------------------------------------------

    traversal_detected = bool(
        TRAVERSAL_PATTERN.search(path)
        or TRAVERSAL_PATTERN.search(decoded_path)
        or TRAVERSAL_EXTENDED_PATTERN.search(normalized_url)
        or TRAVERSAL_EXTENDED_PATTERN.search(decoded_url)
    )

    if traversal_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "path_traversal_pattern",
            "PATH_TRAVERSAL",
            "HIGH",
            "Path traversal pattern detected",
            {
                "original_path": path[:MAX_EVIDENCE_LENGTH],
                "decoded_path": decoded_path[:MAX_EVIDENCE_LENGTH],
            },
            95,
        )

    # --------------------------------------------------------
    # 2. DOUBLE / MULTI-LAYER ENCODING
    # --------------------------------------------------------

    double_encoding_detected = bool(
        DOUBLE_ENCODING_PATTERN.search(normalized_url)
    )

    if double_encoding_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "double_encoding_detected",
            "DOUBLE_ENCODING",
            "MEDIUM",
            "Multiple URL encoding layers detected",
            {
                "matched_value": normalized_url[:MAX_EVIDENCE_LENGTH],
            },
            90,
        )

    decode_rounds = 0
    current_value = normalized_url

    for _ in range(MAX_DECODE_ROUNDS):
        next_value = unquote(current_value)

        if next_value == current_value:
            break

        decode_rounds += 1
        current_value = next_value

    if decode_rounds >= 3:
        add_detection(
            indicators,
            findings,
            evidence,
            "multi_layer_encoding",
            "MULTI_LAYER_ENCODING",
            "MEDIUM",
            "URL required multiple decoding rounds",
            {
                "decode_rounds": decode_rounds,
                "decoded_sample": current_value[:MAX_EVIDENCE_LENGTH],
            },
            90,
        )

    # --------------------------------------------------------
    # 3. REDIRECT PARAMETERS / OPEN REDIRECT
    # --------------------------------------------------------

    redirect_parameters_found = []
    external_redirects = []
    nested_redirects = []

    for key, value in query_parameters:
        normalized_key = safe_decode(key).lower().strip()

        if normalized_key not in REDIRECT_PARAMETERS:
            continue

        redirect_parameters_found.append(normalized_key)

        decoded_value = safe_decode(value).strip()

        if is_external_redirect(decoded_value, hostname):
            external_redirects.append({
                "parameter": normalized_key,
                "destination": decoded_value[:MAX_EVIDENCE_LENGTH],
            })

        # Nested redirect URL check
        try:
            nested = urlparse(decoded_value)

            nested_query = parse_qsl(
                nested.query,
                keep_blank_values=True,
            )

            for nested_key, nested_value in nested_query:
                if nested_key.lower() in REDIRECT_PARAMETERS:
                    if is_external_redirect(nested_value, hostname):
                        nested_redirects.append({
                            "outer_parameter": normalized_key,
                            "nested_parameter": nested_key,
                            "destination": safe_decode(nested_value)[
                                :MAX_EVIDENCE_LENGTH
                            ],
                        })

        except Exception:
            pass

    if redirect_parameters_found:
        add_detection(
            indicators,
            findings,
            evidence,
            "redirect_parameter_present",
            "REDIRECT_PARAMETER",
            "MEDIUM",
            "Redirect-related parameter detected",
            {
                "parameters": sorted(set(redirect_parameters_found)),
            },
            75,
        )

    if external_redirects:
        add_detection(
            indicators,
            findings,
            evidence,
            "external_redirect_destination",
            "POTENTIAL_OPEN_REDIRECT",
            "HIGH",
            "Redirect parameter points to another hostname",
            {
                "destinations": external_redirects,
            },
            90,
        )

    if nested_redirects:
        add_detection(
            indicators,
            findings,
            evidence,
            "nested_external_redirect",
            "NESTED_REDIRECT",
            "Nested redirect destination detected",
            {
                "nested_redirects": nested_redirects,
            },
            90,
        )

    # --------------------------------------------------------
    # 4. SUSPICIOUS FILE EXTENSIONS
    # --------------------------------------------------------

    suspicious_extensions = find_suspicious_extensions(path)

    if suspicious_extensions:
        add_detection(
            indicators,
            findings,
            evidence,
            "suspicious_file_extension",
            "SUSPICIOUS_FILE_EXTENSION",
            "MEDIUM",
            "Potentially risky file extension detected",
            {
                "matched_extensions": suspicious_extensions,
                "path": decoded_path[:MAX_EVIDENCE_LENGTH],
            },
            85,
        )

    # Double extension
    if has_double_extension(path):
        add_detection(
            indicators,
            findings,
            evidence,
            "double_file_extension",
            "DOUBLE_FILE_EXTENSION",
            "HIGH",
            "Potential file extension deception detected",
            {
                "path": decoded_path[:MAX_EVIDENCE_LENGTH],
            },
            95,
        )

    # --------------------------------------------------------
    # 5. SENSITIVE PATH KEYWORDS
    # --------------------------------------------------------

    path_tokens = tokenize_path(decoded_path)

    sensitive_keywords_found = sorted(
        path_tokens.intersection(SENSITIVE_PATH_KEYWORDS)
    )

    if sensitive_keywords_found:
        add_detection(
            indicators,
            findings,
            evidence,
            "sensitive_path_keywords",
            "SENSITIVE_PATH_KEYWORDS",
            "MEDIUM",
            "Sensitive account-related path keywords detected",
            {
                "matched_keywords": sensitive_keywords_found,
            },
            75,
        )

    # --------------------------------------------------------
    # 6. PHISHING KEYWORD INTELLIGENCE
    # --------------------------------------------------------

    phishing_keywords_found = sorted({
        keyword
        for keyword in PHISHING_KEYWORDS
        if contains_keyword(decoded_url.lower(), keyword)
    })

    if phishing_keywords_found:
        add_detection(
            indicators,
            findings,
            evidence,
            "phishing_keyword_detected",
            "PHISHING_KEYWORDS",
            "MEDIUM",
            "Phishing-related keyword detected in URL",
            {
                "matched_keywords": phishing_keywords_found,
                "keyword_count": len(phishing_keywords_found),
            },
            80,
        )

    if len(phishing_keywords_found) >= 3:
        add_detection(
            indicators,
            findings,
            evidence,
            "phishing_keyword_cluster",
            "PHISHING_KEYWORD_CLUSTER",
            "HIGH",
            "Multiple phishing-related keywords detected together",
            {
                "matched_keywords": phishing_keywords_found,
                "keyword_count": len(phishing_keywords_found),
            },
            95,
        )

    # --------------------------------------------------------
    # 7. HIGH-RISK KEYWORD DETECTION
    # --------------------------------------------------------

    high_risk_keywords_found = sorted({
        keyword
        for keyword in HIGH_RISK_KEYWORDS
        if contains_keyword(decoded_url.lower(), keyword)
    })

    if high_risk_keywords_found:
        add_detection(
            indicators,
            findings,
            evidence,
            "high_risk_keywords",
            "HIGH_RISK_KEYWORDS",
            "MEDIUM",
            "High-risk security-related keyword detected",
            {
                "matched_keywords": high_risk_keywords_found,
            },
            85,
        )

    # --------------------------------------------------------
    # 8. SUSPICIOUS QUERY PARAMETER NAMES
    # --------------------------------------------------------

    suspicious_parameter_names = []

    for key, _ in query_parameters:
        normalized_key = safe_decode(key).lower().strip()

        if normalized_key in SUSPICIOUS_QUERY_KEYWORDS:
            suspicious_parameter_names.append(normalized_key)

    if suspicious_parameter_names:
        add_detection(
            indicators,
            findings,
            evidence,
            "suspicious_query_parameter_names",
            "SUSPICIOUS_QUERY_PARAMETERS",
            "MEDIUM",
            "Authentication-related parameter names detected",
            {
                "matched_parameters": sorted(
                    set(suspicious_parameter_names)
                ),
            },
            75,
        )

    # --------------------------------------------------------
    # 9. PERCENT ENCODING
    # --------------------------------------------------------

    encoded_url_detected = bool(
        ENCODED_PATTERN.search(normalized_url)
    )

    if encoded_url_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "percent_encoding_present",
            "URL_ENCODING",
            "MEDIUM",
            "Percent-encoded characters detected",
            {
                "encoded_sample": normalized_url[:MAX_EVIDENCE_LENGTH],
            },
            70,
        )

    # --------------------------------------------------------
    # 10. HEX OBFUSCATION
    # --------------------------------------------------------

    hex_detected = detect_hex_obfuscation(normalized_url)

    if hex_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "hex_pattern_present",
            "HEX_PATTERN",
            "MEDIUM",
            "Hexadecimal-style pattern detected",
            {
                "matched_sample": normalized_url[:MAX_EVIDENCE_LENGTH],
            },
            75,
        )

    # --------------------------------------------------------
    # 11. JAVASCRIPT URI
    # --------------------------------------------------------

    javascript_detected = bool(
        JAVASCRIPT_PATTERN.search(decoded_url)
    )

    if javascript_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "javascript_uri_pattern",
            "JAVASCRIPT_URI",
            "HIGH",
            "JavaScript URI pattern detected",
            {
                "matched_sample": decoded_url[:MAX_EVIDENCE_LENGTH],
            },
            95,
        )

    # --------------------------------------------------------
    # 12. DATA URI
    # --------------------------------------------------------

    data_uri_detected = bool(
        DATA_URI_PATTERN.search(decoded_url)
    )

    if data_uri_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "data_uri_pattern",
            "DATA_URI_PATTERN",
            "MEDIUM",
            "Data URI pattern detected",
            {
                "matched_sample": decoded_url[:MAX_EVIDENCE_LENGTH],
            },
            85,
        )

    # --------------------------------------------------------
    # 13. HTML / INJECTION PATTERNS
    # --------------------------------------------------------

    html_payload_detected = bool(
        HTML_PAYLOAD_PATTERN.search(decoded_url)
    )

    if html_payload_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "html_payload_pattern",
            "HTML_PAYLOAD_PATTERN",
            "MEDIUM",
            "HTML or embedded content pattern detected",
            {
                "matched_sample": decoded_url[:MAX_EVIDENCE_LENGTH],
            },
            85,
        )

    # --------------------------------------------------------
    # 14. SCRIPT EVENT HANDLERS
    # --------------------------------------------------------

    event_handler_detected = bool(
        SCRIPT_EVENT_PATTERN.search(decoded_url)
    )

    if event_handler_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "script_event_handler_pattern",
            "SCRIPT_EVENT_HANDLER",
            "MEDIUM",
            "Script event-handler pattern detected",
            {
                "matched_sample": decoded_url[:MAX_EVIDENCE_LENGTH],
            },
            85,
        )

    # --------------------------------------------------------
    # 15. COMMAND / SCRIPT TOOL KEYWORDS
    # --------------------------------------------------------

    command_matches = sorted({
        match.group(0).lower()
        for match in SUSPICIOUS_COMMAND_PATTERN.finditer(decoded_url)
    })

    if command_matches:
        add_detection(
            indicators,
            findings,
            evidence,
            "command_execution_keywords",
            "COMMAND_EXECUTION_KEYWORDS",
            "MEDIUM",
            "Command or scripting-related strings detected",
            {
                "matched_keywords": command_matches,
            },
            80,
        )

    # --------------------------------------------------------
    # 16. SUSPICIOUS QUERY VALUES
    # --------------------------------------------------------

    suspicious_query_values = []

    for key, value in query_parameters:
        decoded_value = safe_decode(value).lower()
        reasons = []

        if "../" in decoded_value or "..\\" in decoded_value:
            reasons.append("path_traversal")

        if decoded_value.startswith("//"):
            reasons.append("protocol_relative_destination")

        if "javascript:" in decoded_value:
            reasons.append("javascript_uri")

        if re.search(r"<\s*script\b", decoded_value):
            reasons.append("script_markup")

        if re.search(r"\bdata\s*:", decoded_value):
            reasons.append("data_uri")

        if re.search(r"(?:%00|%0a|%0d)", value, re.IGNORECASE):
            reasons.append("encoded_control_character")

        if reasons:
            suspicious_query_values.append({
                "parameter": key,
                "value": value[:MAX_EVIDENCE_LENGTH],
                "reasons": reasons,
            })

    if suspicious_query_values:
        add_detection(
            indicators,
            findings,
            evidence,
            "suspicious_query_value",
            "SUSPICIOUS_QUERY_VALUE",
            "MEDIUM",
            "Potentially suspicious query value detected",
            {
                "matches": suspicious_query_values,
            },
            90,
        )

    # --------------------------------------------------------
    # 17. USERINFO / CREDENTIALS IN AUTHORITY
    # --------------------------------------------------------

    userinfo_detected = bool(
        parsed.username is not None
        or parsed.password is not None
    )

    if userinfo_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "userinfo_present",
            "URL_USERINFO",
            "MEDIUM",
            "URL contains user information before the hostname",
            {
                "hostname": hostname,
                "userinfo_detected": True,
            },
            90,
        )

    # --------------------------------------------------------
    # 18. AT SYMBOL IN AUTHORITY
    # --------------------------------------------------------

    if "@" in parsed.netloc and not userinfo_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "authority_at_symbol",
            "AUTHORITY_AT_SYMBOL",
            "MEDIUM",
            "At-symbol detected inside URL authority",
            {
                "authority_sample": parsed.netloc[:200],
            },
            85,
        )

    # --------------------------------------------------------
    # 19. EMAIL ADDRESS IN URL
    # --------------------------------------------------------

    email_matches = sorted({
        match.group(0)
        for match in EMAIL_PATTERN.finditer(decoded_url)
    })

    if email_matches:
        add_detection(
            indicators,
            findings,
            evidence,
            "email_address_in_url",
            "EMAIL_ADDRESS_IN_URL",
            "MEDIUM",
            "Email address pattern detected inside URL",
            {
                "matched_addresses": email_matches[:5],
            },
            70,
        )

    # --------------------------------------------------------
    # 20. IP-BASED HOSTNAME
    # --------------------------------------------------------

    ip_host_detected = is_ip_address(hostname)

    if ip_host_detected:
        private_ip = is_private_or_special_ip(hostname)

        add_detection(
            indicators,
            findings,
            evidence,
            "ip_address_hostname",
            "IP_ADDRESS_URL",
            "MEDIUM",
            "URL uses an IP address instead of a domain name",
            {
                "hostname": hostname,
                "private_or_special_ip": private_ip,
            },
            80,
        )

    # --------------------------------------------------------
    # 21. HOSTNAME STRUCTURE
    # --------------------------------------------------------

    hostname_labels = get_hostname_labels(hostname)

    if len(hostname_labels) >= 5:
        add_detection(
            indicators,
            findings,
            evidence,
            "excessive_subdomain_depth",
            "EXCESSIVE_SUBDOMAIN",
            "MEDIUM",
            "Hostname contains an unusually large number of subdomain labels",
            {
                "hostname": hostname,
                "label_count": len(hostname_labels),
            },
            75,
        )

    if hostname and len(hostname) >= 50:
        add_detection(
            indicators,
            findings,
            evidence,
            "long_hostname",
            "LONG_HOSTNAME",
            "MEDIUM",
            "Unusually long hostname detected",
            {
                "hostname": hostname,
                "hostname_length": len(hostname),
            },
            75,
        )

    # --------------------------------------------------------
    # 22. PUNYCODE / HOMOGRAPH
    # --------------------------------------------------------

    punycode_detected = "xn--" in hostname

    if punycode_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "punycode_hostname",
            "PUNYCODE_HOSTNAME",
            "MEDIUM",
            "Punycode hostname detected; possible internationalized domain",
            {
                "hostname": hostname,
            },
            80,
        )

    unicode_hostname = hostname.translate(HOMOGLYPH_MAP)

    homoglyph_detected = (
        unicode_hostname != hostname
        and any(ord(char) > 127 for char in hostname)
    )

    if homoglyph_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "unicode_homoglyph_hostname",
            "UNICODE_HOMOGLYPH",
            "HIGH",
            "Unicode lookalike characters detected in hostname",
            {
                "hostname": hostname,
                "normalized_lookalike": unicode_hostname,
            },
            95,
        )

    # --------------------------------------------------------
    # 23. SUSPICIOUS TLD
    # --------------------------------------------------------

    matched_tlds = sorted({
        tld
        for tld in SUSPICIOUS_TLDS
        if hostname.endswith(tld)
    })

    if matched_tlds:
        add_detection(
            indicators,
            findings,
            evidence,
            "suspicious_tld",
            "SUSPICIOUS_TLD",
            "MEDIUM",
            "Hostname uses a TLD commonly associated with higher abuse",
            {
                "hostname": hostname,
                "matched_tlds": matched_tlds,
            },
            70,
        )

    # --------------------------------------------------------
    # 24. URL SHORTENER
    # --------------------------------------------------------

    if hostname in KNOWN_SHORTENER_DOMAINS:
        add_detection(
            indicators,
            findings,
            evidence,
            "url_shortener_domain",
            "URL_SHORTENER",
            "MEDIUM",
            "URL uses a known link-shortening service",
            {
                "hostname": hostname,
            },
            75,
        )

    # --------------------------------------------------------
    # 25. SUSPICIOUS SEPARATOR / CONTROL ENCODING
    # --------------------------------------------------------

    separator_detected = bool(
        MULTIPLE_SEPARATOR_PATTERN.search(normalized_url)
    )

    if separator_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "encoded_control_separator",
            "ENCODED_CONTROL_SEPARATOR",
            "MEDIUM",
            "Encoded control or separator characters detected",
            {
                "matched_sample": normalized_url[:MAX_EVIDENCE_LENGTH],
            },
            85,
        )

    # --------------------------------------------------------
    # 26. DANGEROUS SCHEME
    # --------------------------------------------------------

    dangerous_scheme_detected = bool(
        DANGEROUS_SCHEME_PATTERN.search(normalized_url)
    )

    if dangerous_scheme_detected:
        add_detection(
            indicators,
            findings,
            evidence,
            "dangerous_url_scheme",
            "DANGEROUS_URL_SCHEME",
            "HIGH",
            "Dangerous or non-web URL scheme detected",
            {
                "scheme": parsed.scheme,
            },
            95,
        )

    # --------------------------------------------------------
    # 27. QUERY KEYWORD CLUSTER
    # --------------------------------------------------------

    all_query_text = " ".join(
        f"{key}={value}"
        for key, value in query_parameters
    ).lower()

    query_keyword_matches = sorted({
        keyword
        for keyword in SUSPICIOUS_QUERY_KEYWORDS
        if contains_keyword(all_query_text, keyword)
    })

    if len(query_keyword_matches) >= 2:
        add_detection(
            indicators,
            findings,
            evidence,
            "query_security_keyword_cluster",
            "QUERY_KEYWORD_CLUSTER",
            "MEDIUM",
            "Multiple security-sensitive query keywords detected",
            {
                "matched_keywords": query_keyword_matches,
            },
            85,
        )

    # --------------------------------------------------------
    # 28. URL LENGTH ANOMALY
    # --------------------------------------------------------

    if len(normalized_url) >= 1000:
        add_detection(
            indicators,
            findings,
            evidence,
            "unusually_long_url",
            "LONG_URL",
            "MEDIUM",
            "Unusually long URL detected",
            {
                "url_length": len(normalized_url),
            },
            75,
        )

    # --------------------------------------------------------
    # DEDUPLICATION
    # --------------------------------------------------------

    unique_indicators = list(dict.fromkeys(indicators))

    unique_findings = []
    seen_finding_types = set()

    for finding in findings:
        finding_type = finding.get("type")

        if finding_type not in seen_finding_types:
            seen_finding_types.add(finding_type)
            unique_findings.append(finding)

    # --------------------------------------------------------
    # SUMMARY
    # --------------------------------------------------------

    high_count = sum(
        1 for f in unique_findings
        if f.get("severity") == "HIGH"
    )

    medium_count = sum(
        1 for f in unique_findings
        if f.get("severity") == "MEDIUM"
    )

    # --------------------------------------------------------
    # FINAL RESPONSE
    # --------------------------------------------------------

    return {
        "success": True,
        "url": original_url,
        "normalized_url": normalized_url,
        "hostname": hostname,
        "path": path,
        "decoded_path": decoded_path,
        "query": query,
        "decoded_query": decoded_query,
        "fragment": fragment,

        "attack_patterns_detected": bool(unique_indicators),
        "pattern_count": len(unique_indicators),

        "indicators": unique_indicators,
        "findings": unique_findings,
        "evidence": evidence,

        "summary": {
            "total_indicators": len(unique_indicators),
            "high_findings": high_count,
            "medium_findings": medium_count,
            "decode_rounds": decode_rounds,
            "ip_hostname": ip_host_detected,
            "punycode_detected": punycode_detected,
            "unicode_homoglyph_detected": homoglyph_detected,
            "external_redirects_found": len(external_redirects),
        },

        "analysis_note": (
            "Static URL attack-pattern analysis completed. "
            "Detected indicators are risk signals and do not independently "
            "confirm malicious intent."
        ),
    }


# ============================================================
# BATCH ANALYSIS
# ============================================================

def analyze_multiple_url_attack_patterns(urls: list) -> list:
    """Analyze multiple URLs independently."""

    if not isinstance(urls, list):
        return []

    return [
        analyze_url_attack_patterns(url)
        for url in urls
    ]