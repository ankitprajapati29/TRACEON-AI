# TRACEON AI - Domain Impersonation Detection Engine
# Phase 2: Domain Identity & Brand Impersonation

"""
Detects:
- Official domain matches
- Brand mentions in deceptive hostnames
- Typosquatting / lookalike domains
- Character substitutions
- Brand names in subdomains
- Suspicious domain keywords
- Unicode / Punycode indicators
- Brand + suspicious context combinations

Evidence-based detection:
A single weak signal does not confirm malicious activity.
"""

import re
from urllib.parse import urlparse

from .brand_registry import BRAND_REGISTRY


# ==========================================================
# CONFIGURATION
# ==========================================================

SUSPICIOUS_DOMAIN_WORDS = {
    "login", "signin", "sign-in", "signon",
    "verify", "verification", "secure", "security",
    "account", "update", "confirm", "confirmation",
    "auth", "authenticate", "wallet", "support",
    "help", "claim", "reward", "bonus", "free",
    "gift", "alert", "unlock", "recover", "recovery",
    "validate", "payment", "refund", "password",
    "credential", "credentials", "otp", "bank",
    "web", "portal", "access", "limited", "suspended",
    "suspend", "restore", "official", "customer",
    "service", "servicecenter", "check", "securelogin",
    "premium", "mod", "mods", "modded", "apk",
    "download", "install", "crack", "hack",
    "activation", "activate", "subscription",
}

# Context words that may be appended to a brand in a single label.
BRAND_CONTEXT_SUFFIXES = SUSPICIOUS_DOMAIN_WORDS | {
    "app", "apps", "site", "online", "website",
    "mobile", "store", "india", "official",
}

CHARACTER_SUBSTITUTIONS = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
}

MIN_ALIAS_LENGTH = 3

# Common multi-part public suffixes.
COMMON_SECOND_LEVEL_SUFFIXES = {
    "co.in", "com.in", "net.in", "org.in", "gov.in",
    "ac.in", "edu.in", "co.uk", "org.uk", "gov.uk",
    "ac.uk", "com.au", "net.au", "org.au", "co.jp",
    "co.kr", "com.br", "com.cn", "com.sg", "co.nz",
    "com.mx", "com.tr", "com.tw", "com.hk", "com.my",
    "com.ph", "com.pk", "com.bd", "com.sa", "com.eg",
}


# ==========================================================
# DOMAIN UTILITIES
# ==========================================================

def extract_hostname(url: str) -> str:
    """Extract hostname safely from URL or domain input."""

    if not isinstance(url, str) or not url.strip():
        return ""

    value = url.strip()

    if not value.startswith(("http://", "https://")):
        value = "https://" + value

    try:
        parsed = urlparse(value)
        hostname = parsed.hostname or ""
        return hostname.lower().strip(".")

    except (ValueError, UnicodeError):
        return ""


def normalize_domain(domain: str) -> str:
    """Normalize hostname and convert Unicode domain to Punycode."""

    if not isinstance(domain, str) or not domain:
        return ""

    domain = domain.lower().strip().strip(".")

    try:
        domain = domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        pass

    return domain


def get_domain_labels(domain: str) -> list:
    """Return hostname labels."""

    return [
        label
        for label in normalize_domain(domain).split(".")
        if label
    ]


def get_approximate_root_domain(domain: str) -> str:
    """
    Approximate registrable-domain extraction.

    This is a lightweight fallback and not a full Public Suffix List
    implementation.
    """

    labels = get_domain_labels(domain)

    if len(labels) <= 2:
        return ".".join(labels)

    last_two = ".".join(labels[-2:])
    last_three = ".".join(labels[-3:])

    if last_two in COMMON_SECOND_LEVEL_SUFFIXES:
        return last_three

    return last_two


def get_domain_name(domain: str) -> str:
    """Extract registrable domain name without suffix."""

    root = get_approximate_root_domain(domain)
    labels = root.split(".")

    if len(labels) >= 2:
        return labels[-2]

    return root


def normalize_brand_text(value: str) -> str:
    """Normalize text for brand-label comparison."""

    if not isinstance(value, str):
        return ""

    return re.sub(r"[^a-z0-9]", "", value.lower())


def split_hostname_tokens(hostname: str) -> set:
    """
    Split hostname labels into useful tokens.

    Handles:
        spotify-premium-login
        spotify_premium_login
        spotify.premium.login
    """

    tokens = set()

    for label in get_domain_labels(hostname):
        parts = re.split(r"[-_]", label.lower())

        for part in parts:
            cleaned = normalize_brand_text(part)

            if cleaned:
                tokens.add(cleaned)

    return tokens


# ==========================================================
# STRING SIMILARITY
# ==========================================================

def levenshtein_distance(a: str, b: str) -> int:
    """Calculate Levenshtein edit distance."""

    if a == b:
        return 0

    if not a:
        return len(b)

    if not b:
        return len(a)

    previous_row = list(range(len(b) + 1))

    for i, char_a in enumerate(a, start=1):
        current_row = [i]

        for j, char_b in enumerate(b, start=1):
            insert_cost = current_row[j - 1] + 1
            delete_cost = previous_row[j] + 1
            replace_cost = previous_row[j - 1] + (
                char_a != char_b
            )

            current_row.append(
                min(insert_cost, delete_cost, replace_cost)
            )

        previous_row = current_row

    return previous_row[-1]


def similarity_score(a: str, b: str) -> float:
    """Return similarity score between 0.0 and 1.0."""

    if not a or not b:
        return 0.0

    distance = levenshtein_distance(a, b)
    maximum_length = max(len(a), len(b))

    if maximum_length == 0:
        return 1.0

    return round(1 - (distance / maximum_length), 4)


def normalize_lookalike_characters(value: str) -> str:
    """Normalize common numeric character substitutions."""

    normalized = value.lower()

    for original, replacement in CHARACTER_SUBSTITUTIONS.items():
        normalized = normalized.replace(original, replacement)

    return normalized


# ==========================================================
# BRAND REGISTRY HELPERS
# ==========================================================

def get_brand_identifiers(brand: str, data: dict) -> set:
    """Build normalized identifiers for a brand."""

    identifiers = set()

    normalized_brand = normalize_brand_text(brand)

    if len(normalized_brand) >= MIN_ALIAS_LENGTH:
        identifiers.add(normalized_brand)

    for alias in data.get("aliases", []):
        normalized_alias = normalize_brand_text(alias)

        if len(normalized_alias) >= MIN_ALIAS_LENGTH:
            identifiers.add(normalized_alias)

    for official_domain in data.get("domains", []):
        official_name = get_domain_name(
            normalize_domain(official_domain)
        )

        normalized_official_name = normalize_brand_text(
            official_name
        )

        if len(normalized_official_name) >= MIN_ALIAS_LENGTH:
            identifiers.add(normalized_official_name)

    return identifiers


def get_all_brand_identifiers() -> dict:
    """Return normalized identifiers for every registered brand."""

    result = {}

    for brand, data in BRAND_REGISTRY.items():
        result[brand] = get_brand_identifiers(brand, data)

    return result


# ==========================================================
# OFFICIAL DOMAIN LOOKUP
# ==========================================================

def get_official_domain_matches(domain: str) -> list:
    """
    Match exact official domains and their subdomains.

    Safe boundary matching:
        example.com             -> match
        sub.example.com         -> match
        example.com.fake.xyz     -> no match
        notexample.com          -> no match
    """

    matches = []
    domain = normalize_domain(domain)

    if not domain:
        return matches

    for brand, data in BRAND_REGISTRY.items():
        for official_domain in data.get("domains", []):
            official_domain = normalize_domain(official_domain)

            if not official_domain:
                continue

            if (
                domain == official_domain
                or domain.endswith("." + official_domain)
            ):
                matches.append({
                    "brand": brand,
                    "matched_official_domain": official_domain,
                })

    return matches


# ==========================================================
# BRAND MENTION DETECTION
# ==========================================================

def find_brand_mentions(hostname: str) -> list:
    """
    Detect brand identifiers in hostname labels.

    Supports:
        spotify.com
        spotify-premium-login.xyz
        spotify.com.fake.xyz

    Does NOT automatically match:
        notspotify.com
        myspotifyplaylist.com
    """

    normalized_hostname = normalize_domain(hostname)

    if not normalized_hostname:
        return []

    labels = get_domain_labels(normalized_hostname)
    normalized_labels = {
        normalize_brand_text(label)
        for label in labels
    }

    root_domain = get_approximate_root_domain(
        normalized_hostname
    )

    normalized_root_name = normalize_brand_text(
        get_domain_name(root_domain)
    )

    found = []

    for brand, data in BRAND_REGISTRY.items():
        identifiers = get_brand_identifiers(brand, data)
        matched = False

        for identifier in identifiers:
            # Exact hostname label.
            if identifier in normalized_labels:
                matched = True
                break

            # Exact root domain name.
            if identifier == normalized_root_name:
                matched = True
                break

            # Brand prefix with a recognized contextual suffix.
            # Example: spotifypremiummodapk
            for label in labels:
                normalized_label = normalize_brand_text(label)

                if not normalized_label.startswith(identifier):
                    continue

                remainder = normalized_label[len(identifier):]

                if not remainder:
                    matched = True
                    break

                # Avoid arbitrary substring matching.
                # Only accept brand prefixes followed by known
                # contextual terms or suspicious terms.
                if any(
                    remainder.startswith(context)
                    for context in BRAND_CONTEXT_SUFFIXES
                    if context
                ):
                    matched = True
                    break

            if matched:
                break

        if matched:
            found.append(brand)

    return sorted(set(found))


# ==========================================================
# SIMILARITY CANDIDATES
# ==========================================================

def get_brand_similarity_candidates() -> dict:
    """Build normalized brand-name candidates from registry."""

    candidates = {}

    for brand, data in BRAND_REGISTRY.items():
        candidates[brand] = get_brand_identifiers(
            brand, data
        )

    return candidates


# ==========================================================
# CONTEXT UTILITIES
# ==========================================================

def get_suspicious_keywords(hostname: str) -> list:
    """Find suspicious keyword tokens in hostname."""

    found = set()
    hostname = normalize_domain(hostname)

    if not hostname:
        return []

    for label in get_domain_labels(hostname):
        tokens = re.split(r"[-_]", label.lower())

        for token in tokens:
            token = normalize_brand_text(token)

            if token in SUSPICIOUS_DOMAIN_WORDS:
                found.add(token)

        # Detect keywords embedded in combined labels.
        normalized_label = normalize_brand_text(label)

        for word in SUSPICIOUS_DOMAIN_WORDS:
            if len(word) < 4:
                continue

            if normalized_label.endswith(word):
                found.add(word)

    return sorted(found)


def detect_brand_prefix_context(hostname: str, brands: list) -> list:
    """
    Detect contextual suffixes attached directly to brand names.

    Example:
        spotifypremiummodapk
    """

    results = []

    for label in get_domain_labels(hostname):
        normalized_label = normalize_brand_text(label)

        for brand in brands:
            data = BRAND_REGISTRY.get(brand, {})
            identifiers = get_brand_identifiers(brand, data)

            for identifier in identifiers:
                if not normalized_label.startswith(identifier):
                    continue

                remainder = normalized_label[len(identifier):]

                if not remainder:
                    continue

                matched_context = [
                    word for word in BRAND_CONTEXT_SUFFIXES
                    if word and remainder.startswith(word)
                ]

                if matched_context:
                    results.extend(matched_context)

    return sorted(set(results))


# ==========================================================
# IMPERSONATION ANALYSIS
# ==========================================================

def analyze_brand_impersonation(url: str) -> dict:
    """Analyze URL for potential brand impersonation."""

    hostname = extract_hostname(url)

    if not hostname:
        return {
            "success": False,
            "error": "Invalid URL or hostname",
        }

    normalized_hostname = normalize_domain(hostname)

    root_domain = get_approximate_root_domain(
        normalized_hostname
    )

    domain_name = get_domain_name(root_domain)

    labels = get_domain_labels(normalized_hostname)

    official_matches = get_official_domain_matches(
        normalized_hostname
    )

    mentioned_brands = find_brand_mentions(
        normalized_hostname
    )

    indicators = []
    evidence = []

    detected_brand = None
    official_domain = None

    best_similarity = 0.0
    similarity_brand = None
    substitution_detected = False

    # ------------------------------------------------------
    # 1. OFFICIAL DOMAIN MATCH
    # ------------------------------------------------------

    if official_matches:
        indicators.append("official_domain_match")

        evidence.append(
            "Hostname matches a registered official brand domain."
        )

        detected_brand = official_matches[0]["brand"]
        official_domain = (
            official_matches[0]["matched_official_domain"]
        )

    # ------------------------------------------------------
    # 2. EXACT / CONTEXTUAL BRAND MENTION
    # ------------------------------------------------------

    if mentioned_brands and not official_matches:
        indicators.append("brand_name_in_hostname")

        evidence.append(
            "A known brand identifier appears in the hostname."
        )

        if not detected_brand:
            detected_brand = mentioned_brands[0]

    # ------------------------------------------------------
    # 3. BRAND IN NON-OFFICIAL SUBDOMAIN STRUCTURE
    # ------------------------------------------------------

    if (
        len(labels) > 2
        and mentioned_brands
        and not official_matches
    ):
        indicators.append(
            "brand_in_non_official_subdomain_structure"
        )

        evidence.append(
            "A brand identifier appears in a hostname "
            "that does not match its registered official domain."
        )

    # ------------------------------------------------------
    # 4. BRAND SIMILARITY ANALYSIS
    # ------------------------------------------------------

    similarity_candidates = get_brand_similarity_candidates()

    normalized_domain_name = normalize_brand_text(
        domain_name
    )

    normalized_domain_substitution = (
        normalize_lookalike_characters(
            normalized_domain_name
        )
    )

    for brand, candidates in similarity_candidates.items():
        for candidate in candidates:
            if not candidate:
                continue

            if len(candidate) < MIN_ALIAS_LENGTH:
                continue

            normal_similarity = similarity_score(
                normalized_domain_name,
                candidate
            )

            substitution_similarity = similarity_score(
                normalized_domain_substitution,
                normalize_lookalike_characters(candidate)
            )

            current_similarity = max(
                normal_similarity,
                substitution_similarity
            )

            if current_similarity > best_similarity:
                best_similarity = current_similarity
                similarity_brand = brand

                substitution_detected = (
                    normalized_domain_name
                    != normalized_domain_substitution
                    and substitution_similarity > normal_similarity
                )

    # Similarity is evidence, not proof.
    if best_similarity >= 0.90 and not official_matches:
        indicators.append("high_brand_similarity")

        evidence.append(
            "Registrable domain name is highly similar "
            "to a known brand identifier."
        )

    elif best_similarity >= 0.75 and not official_matches:
        indicators.append("moderate_brand_similarity")

        evidence.append(
            "Registrable domain name has moderate similarity "
            "to a known brand identifier."
        )

    if (
        best_similarity >= 0.75
        and similarity_brand
        and not detected_brand
    ):
        detected_brand = similarity_brand

    # ------------------------------------------------------
    # 5. CHARACTER SUBSTITUTION
    # ------------------------------------------------------

    if substitution_detected and not official_matches:
        indicators.append("possible_character_substitution")

        evidence.append(
            "Numeric characters may be replacing letters "
            "in a brand-like domain name."
        )

    # ------------------------------------------------------
    # 6. SUSPICIOUS KEYWORDS
    # ------------------------------------------------------

    suspicious_words_found = []

    if not official_matches:
        suspicious_words_found = get_suspicious_keywords(
            normalized_hostname
        )

    if suspicious_words_found:
        indicators.append("suspicious_domain_keywords")

        evidence.append(
            "Potentially deceptive domain keywords detected: "
            + ", ".join(suspicious_words_found)
        )

    # ------------------------------------------------------
    # 7. HYPHEN SIGNAL
    # ------------------------------------------------------

    if "-" in domain_name:
        indicators.append("hyphenated_domain_name")

        evidence.append(
            "Domain name contains a hyphen. "
            "This is contextual evidence, not proof of maliciousness."
        )

    # ------------------------------------------------------
    # 8. PUNYCODE / IDN
    # ------------------------------------------------------

    if any("xn--" in label for label in labels):
        indicators.append("punycode_domain")

        evidence.append(
            "Hostname contains an IDN/Punycode label."
        )

    # ------------------------------------------------------
    # 9. BRAND + SUSPICIOUS KEYWORD
    # ------------------------------------------------------

    contextual_keywords = suspicious_words_found.copy()

    contextual_keywords.extend(
        detect_brand_prefix_context(
            normalized_hostname,
            mentioned_brands
        )
    )

    contextual_keywords = sorted(
        set(contextual_keywords)
    )

    if (
        mentioned_brands
        and contextual_keywords
        and not official_matches
    ):
        indicators.append(
            "brand_and_suspicious_keyword_combination"
        )

        evidence.append(
            "Brand identifier and suspicious keywords "
            "appear together in a non-official hostname."
        )

    # ------------------------------------------------------
    # 10. VERDICT
    # ------------------------------------------------------

    unique_indicators = sorted(set(indicators))

    high_similarity = (
        "high_brand_similarity" in unique_indicators
    )

    strong_context_signals = {
        "brand_in_non_official_subdomain_structure",
        "brand_and_suspicious_keyword_combination",
        "possible_character_substitution",
    }

    contextual_signals = any(
        signal in unique_indicators
        for signal in strong_context_signals
    )

    medium_signals = any(
        signal in unique_indicators
        for signal in {
            "moderate_brand_similarity",
            "brand_in_non_official_subdomain_structure",
            "brand_and_suspicious_keyword_combination",
        }
    )

    if official_matches:
        confidence = "HIGH"
        verdict = "LIKELY_LEGITIMATE_OFFICIAL_DOMAIN"

    elif high_similarity and contextual_signals:
        confidence = "HIGH"
        verdict = "POTENTIAL_BRAND_IMPERSONATION"

    elif medium_signals or (
        high_similarity and mentioned_brands
    ):
        confidence = "MEDIUM"
        verdict = "SUSPICIOUS_BRAND_RELATED_DOMAIN"

    elif mentioned_brands or high_similarity:
        confidence = "LOW"
        verdict = "BRAND_MENTION_DETECTED"

    else:
        confidence = "LOW"
        verdict = "NO_BRAND_IMPERSONATION_SIGNAL_DETECTED"

    # ------------------------------------------------------
    # 11. FINAL RESULT
    # ------------------------------------------------------

    return {
        "success": True,
        "url": url,
        "hostname": hostname,
        "root_domain": root_domain,
        "domain_name": domain_name,
        "detected_brand": detected_brand,
        "official_domain": official_domain,
        "official_domain_match": bool(official_matches),
        "similarity_score": round(best_similarity, 4),
        "mentioned_brands": mentioned_brands,
        "impersonation_suspected": verdict in {
            "POTENTIAL_BRAND_IMPERSONATION",
            "SUSPICIOUS_BRAND_RELATED_DOMAIN",
        },
        "verdict": verdict,
        "confidence": confidence,
        "indicators": unique_indicators,
        "evidence": evidence,
    }


# ==========================================================
# BATCH ANALYSIS
# ==========================================================

def analyze_multiple_urls(urls: list) -> list:
    """Analyze multiple URLs."""

    if not isinstance(urls, list):
        return []

    return [
        analyze_brand_impersonation(url)
        for url in urls
    ]
