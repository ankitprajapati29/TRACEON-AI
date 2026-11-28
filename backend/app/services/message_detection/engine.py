
"""
TRACEON AI
Unified Message + URL Cyber Fraud Intelligence Engine

Version: 2.1.0

Pipeline:
Message
  -> Normalization
  -> Context Analysis
  -> Scam Taxonomy
  -> URL Extraction
  -> Existing URL Analyzer
  -> Per-URL Result Mapping
  -> Risk Fusion
  -> Evidence Deduplication
  -> Unified Report
"""

from __future__ import annotations
"""
TRACEON AI
Unified Message + URL Cyber Fraud Intelligence Engine

Version: 2.1.0

Pipeline:
Message
  -> Normalization
  -> Context Analysis
  -> Scam Taxonomy
  -> URL Extraction
  -> Existing URL Analyzer
  -> Per-URL Result Mapping
  -> Risk Fusion
  -> Evidence Deduplication
  -> Unified Report
"""

import logging
import math
import re

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.services.message_detection.normalizer import normalize_message
from app.services.message_detection.context import analyze_context
from app.services.message_detection.taxonomy import (
    SCAM_TAXONOMY,
    get_taxonomy_summary,
)
from app.services.risk_assessment import assess_risk


logger = logging.getLogger("traceon.intelligence")


# ============================================================
# CONFIGURATION
# ============================================================

ENGINE_NAME = "TRACEON AI Unified Cyber Fraud Intelligence Engine"
ENGINE_VERSION = "2.1.0"

MAX_MESSAGE_LENGTH = 10000
MAX_URLS = 30
MAX_INDICATORS_PER_CATEGORY = 30

HIGH_RISK_THRESHOLD = 60
MEDIUM_RISK_THRESHOLD = 30

UNKNOWN = "UNKNOWN"
LOW = "LOW"
MEDIUM = "MEDIUM"
HIGH = "HIGH"
CRITICAL = "CRITICAL"


# ============================================================
# URL EXTRACTION
# ============================================================

URL_PATTERN = re.compile(
    r"""(?ix)
    (?<![\w@])
    (?:
        https?://
        |
        www\.
    )
    [^\s<>"'`]+
    """
)

BARE_DOMAIN_PATTERN = re.compile(
    r"""(?ix)
    (?<![\w@./-])
    (?:
        [a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?
        \.
    )+
    (?:
        com|net|org|in|co|io|ai|app|dev|info|biz|xyz|
        online|site|top|live|tech|store|shop|cloud|me|
        cc|gov|edu|uk|us|eu|pro|vip|work|click|link|
        space|tech|website|digital|world|today|icu
    )
    (?::\d{1,5})?
    (?:/[^\s<>"'`]*)?
    """
)

URL_CLEAN_PATTERN = re.compile(r"""[.,!?;:)\]}]+$""")


def clean_extracted_url(url: str) -> str:
    """Remove punctuation accidentally captured around a URL."""

    return URL_CLEAN_PATTERN.sub("", (url or "").strip())


def extract_urls(text: str) -> List[str]:
    """
    Extract HTTP, HTTPS, WWW and supported bare-domain URLs.
    Preserve original URL casing for analysis.
    """

    if not isinstance(text, str) or not text:
        return []

    candidates = []

    for pattern in (URL_PATTERN, BARE_DOMAIN_PATTERN):
        for match in pattern.finditer(text):
            candidate = clean_extracted_url(match.group(0))

            if candidate:
                candidates.append(candidate)

    unique_urls = []
    seen = set()

    for url in candidates:
        key = normalize_url_for_dedup(url)

        if not key or key in seen:
            continue

        seen.add(key)
        unique_urls.append(url)

        if len(unique_urls) >= MAX_URLS:
            break

    return unique_urls


# ============================================================
# URL NORMALIZATION
# ============================================================

def normalize_url_for_analysis(url: str) -> str:
    """Add HTTPS when the extracted URL has no explicit scheme."""

    value = (url or "").strip()

    if value.startswith("//"):
        return "https:" + value

    if re.match(r"(?i)^https?://", value):
        return value

    return "https://" + value.lstrip("/")


def normalize_url_for_dedup(url: str) -> str:
    """
    Canonical key for matching extracted URLs with analyzer results.

    - Scheme is ignored.
    - WWW prefix is ignored.
    - Hostname is case-insensitive.
    - Path and query casing are preserved.
    - Root trailing slash is ignored.
    - Non-root trailing slash is preserved.
    """

    value = (url or "").strip()

    if not value:
        return ""

    normalized = normalize_url_for_analysis(value)

    try:
        parsed = urlparse(normalized)

        hostname = (parsed.hostname or "").lower()

        if not hostname:
            return value

        if hostname.startswith("www."):
            hostname = hostname[4:]

        port = parsed.port

        if port and not (
            parsed.scheme.lower() == "https" and port == 443
        ) and not (
            parsed.scheme.lower() == "http" and port == 80
        ):
            hostname = f"{hostname}:{port}"

        path = parsed.path or ""

        if path == "/":
            path = ""

        query = parsed.query
        fragment = parsed.fragment

        result = hostname + path

        if query:
            result += "?" + query

        if fragment:
            result += "#" + fragment

        return result

    except Exception:
        return value


# ============================================================
# SAFE HELPERS
# ============================================================

def safe_text(value: Any) -> str:
    if value is None:
        return ""

    try:
        return str(value)
    except Exception:
        return ""


def safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default

    try:
        number = float(value)

        if not math.isfinite(number):
            return default

        return max(0, min(100, int(number)))

    except (TypeError, ValueError, OverflowError):
        return default


def get_nested(data: Any, *keys: str, default=None):
    current = data

    for key in keys:
        if not isinstance(current, dict):
            return default

        current = current.get(key)

    return default if current is None else current


def unique_strings(items: List[Any]) -> List[str]:
    result = []
    seen = set()

    for item in items:
        value = safe_text(item).strip()

        if not value:
            continue

        key = value.casefold()

        if key not in seen:
            seen.add(key)
            result.append(value)

    return result


def get_risk_level(score: int) -> str:
    score = safe_int(score)

    if score >= HIGH_RISK_THRESHOLD:
        return HIGH

    if score >= MEDIUM_RISK_THRESHOLD:
        return MEDIUM

    return LOW


def normalize_risk_level(level: Any, score: int = 0) -> str:
    value = safe_text(level).upper().strip()

    if value in {"CRITICAL", "VERY HIGH", "SEVERE"}:
        return CRITICAL

    if value in {HIGH, MEDIUM, LOW, UNKNOWN}:
        return value

    return get_risk_level(score)


# ============================================================
# TAXONOMY INDICATOR MATCHING
# ============================================================

def compile_indicator_pattern(indicator: str):
    indicator = safe_text(indicator).strip()

    if not indicator:
        return None

    try:
        escaped = re.escape(indicator)
        escaped = escaped.replace(r"\ ", r"\s+")

        return re.compile(
            rf"(?<!\w){escaped}(?!\w)",
            re.IGNORECASE
        )

    except re.error:
        return None


def match_indicators(
    text: str,
    indicators: List[Any]
) -> List[Dict[str, Any]]:

    if not text or not indicators:
        return []

    matches = []
    seen = set()

    for indicator in indicators:

        indicator_text = safe_text(indicator).strip()

        if not indicator_text:
            continue

        pattern = compile_indicator_pattern(indicator_text)

        if pattern is None:
            continue

        for match in pattern.finditer(text):

            key = (
                indicator_text.casefold(),
                match.start(),
                match.end()
            )

            if key in seen:
                continue

            seen.add(key)

            matches.append({
                "indicator": indicator_text,
                "matched_text": match.group(0),
                "start": match.start(),
                "end": match.end(),
                "evidence_type": "TAXONOMY_INDICATOR"
            })

            if len(matches) >= MAX_INDICATORS_PER_CATEGORY:
                return matches

    return matches


# ============================================================
# URL STRUCTURAL INTELLIGENCE
# ============================================================

def analyze_url_signals(urls: List[str]) -> Dict[str, Any]:

    signals = []
    suspicious_urls = []

    suspicious_tlds = {
        ".xyz", ".top", ".click", ".work",
        ".tk", ".ml", ".ga", ".cf", ".gq"
    }

    deceptive_keywords = {
        "verify", "secure", "login", "update",
        "account", "bank", "reward", "claim",
        "wallet", "kyc", "support", "refund",
        "official"
    }

    for url in urls:

        normalized_url = normalize_url_for_analysis(url)

        try:
            parsed = urlparse(normalized_url)
            hostname = (parsed.hostname or "").lower()

        except Exception:
            hostname = ""

        current_signals = []

        if not hostname:

            current_signals.append({
                "type": "INVALID_OR_UNPARSEABLE_URL",
                "severity": MEDIUM,
                "description": "URL hostname could not be parsed."
            })

        else:

            if re.fullmatch(
                r"\d{1,3}(?:\.\d{1,3}){3}",
                hostname
            ):

                current_signals.append({
                    "type": "IP_BASED_HOST",
                    "severity": HIGH,
                    "description": "URL uses an IP address instead of a domain."
                })

            if "xn--" in hostname:

                current_signals.append({
                    "type": "PUNYCODE_DOMAIN",
                    "severity": HIGH,
                    "description": "Domain contains Punycode encoding."
                })

            if any(hostname.endswith(tld) for tld in suspicious_tlds):

                current_signals.append({
                    "type": "SUSPICIOUS_TLD",
                    "severity": MEDIUM,
                    "description": "Domain uses a commonly abused top-level domain."
                })

            # Match complete hostname labels instead of arbitrary substrings.
            labels = set(hostname.split("."))

            matched_keywords = sorted(
                keyword
                for keyword in deceptive_keywords
                if any(
                    keyword in re.findall(r"[a-z0-9]+", label)
                    for label in labels
                )
            )

            if matched_keywords:

                current_signals.append({
                    "type": "DECEPTIVE_DOMAIN_KEYWORD",
                    "severity": MEDIUM,
                    "description": (
                        "Domain contains sensitive or trust-related keywords."
                    ),
                    "matched_keywords": matched_keywords
                })

        if current_signals:
            suspicious_urls.append(url)

        signals.append({
            "url": url,
            "normalized_url": normalized_url,
            "hostname": hostname,
            "signals": current_signals,
            "signal_count": len(current_signals)
        })

    return {
        "total_urls": len(urls),
        "urls_with_signals": len(suspicious_urls),
        "suspicious_urls": suspicious_urls,
        "url_signals": signals
    }


# ============================================================
# CONTEXT INTELLIGENCE
# ============================================================

def analyze_message_context(message: str) -> Dict[str, Any]:

    try:

        context = analyze_context(message)

        if not isinstance(context, dict):
            raise TypeError("Invalid context analysis response.")

        return {
            "success": True,
            "context_type": context.get(
                "context_type",
                "active_or_unknown"
            ),
            "is_negated": bool(context.get("is_negated", False)),
            "is_discussion": bool(context.get("is_discussion", False)),
            "has_quoted_content": bool(
                context.get("has_quoted_content", False)
            ),
            "has_active_instruction": bool(
                context.get("has_active_instruction", False)
            ),
            "raw_context": context
        }

    except Exception as exc:

        logger.exception("Context analysis failed: %s", exc)

        return {
            "success": False,
            "context_type": "active_or_unknown",
            "is_negated": False,
            "is_discussion": False,
            "has_quoted_content": False,
            "has_active_instruction": False,
            "raw_context": {},
            "error": str(exc)
        }


def should_suppress_detection(context: Dict[str, Any]) -> bool:

    if context.get("has_active_instruction"):
        return False

    if context.get("is_discussion"):
        return False

    if context.get("has_quoted_content"):
        return False

    if context.get("context_type") == "safety_warning_or_negated_instruction":
        return True

    return bool(context.get("is_negated", False))


# ============================================================
# TAXONOMY INTELLIGENCE
# ============================================================

def detect_candidate_categories(
    message: str,
    context: Dict[str, Any]
) -> Dict[str, Any]:

    candidates = []

    if not isinstance(SCAM_TAXONOMY, dict):
        return {
            "candidate_categories": [],
            "total_categories_matched": 0,
            "detection_suppressed": False
        }

    for category_id, category_data in SCAM_TAXONOMY.items():

        if not isinstance(category_data, dict):
            continue

        indicators = category_data.get("indicators", [])

        if not isinstance(indicators, list):
            continue

        matched = match_indicators(message, indicators)

        if not matched:
            continue

        subtypes = category_data.get("subtypes", [])

        candidates.append({
            "category_id": category_id,
            "category_name": category_data.get(
                "name",
                category_id
            ),
            "priority": category_data.get("priority"),
            "matched_indicators": matched,
            "matched_indicator_count": len(matched),
            "registered_subtypes": (
                len(subtypes) if isinstance(subtypes, list) else 0
            ),
            "evidence_type": "TAXONOMY_INDICATOR_MATCH"
        })

    suppressed = should_suppress_detection(context)

    if suppressed:
        candidates = []

    return {
        "candidate_categories": candidates,
        "total_categories_matched": len(candidates),
        "detection_suppressed": suppressed,
        "suppression_reason": (
            "Safety warning / negated instruction context."
            if suppressed else None
        )
    }


# ============================================================
# MESSAGE RISK ANALYSIS
# ============================================================

def analyze_message_risk(
    category_analysis: Dict[str, Any],
    context: Dict[str, Any]
) -> Dict[str, Any]:

    try:

        assessment = assess_risk(
            category_analysis,
            context.get("raw_context", {})
        )

        if not isinstance(assessment, dict):
            raise TypeError("Invalid risk assessment response.")

        score = safe_int(assessment.get("risk_score", 0))

        level = normalize_risk_level(
            assessment.get("risk_level"),
            score
        )

        return {
            "success": True,
            "risk_score": score,
            "risk_level": level,
            "recommendation": assessment.get(
                "recommendation",
                "Review the message carefully."
            ),
            "reasons": assessment.get("reasons", []),
            "raw_assessment": assessment
        }

    except Exception as exc:

        logger.exception("Message risk assessment failed: %s", exc)

        return {
            "success": False,
            "risk_score": 0,
            "risk_level": UNKNOWN,
            "recommendation": (
                "Message risk assessment could not be completed. "
                "Do not trust the message until manually verified."
            ),
            "reasons": [],
            "error": str(exc),
            "raw_assessment": {}
        }


# ============================================================
# EXISTING URL ANALYZER ADAPTER
# ============================================================

def get_existing_url_analyzer():
    """
    Import the existing TRACEON URL analyzer.
    Its analyze_urls() function accepts complete message text.
    """

    from security.url_analyzer.analyzer import analyze_urls

    return analyze_urls


def extract_analyzer_results(raw_result: Any) -> List[Dict[str, Any]]:
    """
    TRACEON URL analyzer currently returns:
        {
            "urls": [
                {
                    "original_url": "...",
                    "normalized_url": "...",
                    "risk_score": 0,
                    "risk_level": "LOW",
                    "security_findings": []
                }
            ],
            "overall_risk_score": 0,
            "overall_risk_level": "LOW"
        }

    Also supports common alternate response keys.
    """

    if isinstance(raw_result, list):
        return [
            item for item in raw_result
            if isinstance(item, dict)
        ]

    if not isinstance(raw_result, dict):
        return []

    for key in (
        "urls",
        "url_results",
        "results",
        "url_analysis",
        "analyses"
    ):

        value = raw_result.get(key)

        if isinstance(value, list):
            return [
                item for item in value
                if isinstance(item, dict)
            ]

    if any(
        key in raw_result
        for key in (
            "risk_score",
            "score",
            "risk_level",
            "findings",
            "security_findings"
        )
    ):
        return [raw_result]

    return []


def get_result_url(item: Dict[str, Any]) -> str:

    for key in (
        "original_url",
        "url",
        "input_url",
        "target",
        "scanned_url",
        "normalized_url"
    ):

        value = item.get(key)

        if isinstance(value, str) and value.strip():
            return value.strip()

    return ""


def normalize_url_result(
    item: Any,
    original_url: str
) -> Dict[str, Any]:

    if not isinstance(item, dict):
        item = {}

    score = safe_int(
        item.get("risk_score", item.get("score", 0))
    )

    level = normalize_risk_level(
        item.get("risk_level", item.get("level")),
        score
    )

    findings = item.get(
        "security_findings",
        item.get(
            "findings",
            item.get("indicators", [])
        )
    )

    if not isinstance(findings, list):
        findings = [findings] if findings else []

    return {
        "url": original_url,
        "normalized_url": normalize_url_for_analysis(original_url),
        "risk_score": score,
        "risk_level": level,
        "security_findings": findings,
        "analysis_status": "ANALYZED",
        "security_modules_successful": item.get(
            "security_modules_successful",
            item.get("modules_successful", [])
        ),
        "security_modules_failed": item.get(
            "security_modules_failed",
            item.get("modules_failed", [])
        ),
        "raw_result": item
    }


def unknown_url_result(
    url: str,
    error: Optional[str] = None
) -> Dict[str, Any]:

    return {
        "url": url,
        "normalized_url": normalize_url_for_analysis(url),
        "risk_score": 0,
        "risk_level": UNKNOWN,
        "security_findings": [],
        "analysis_status": "UNKNOWN",
        "error": error,
        "raw_result": None
    }


# ============================================================
# URL ANALYSIS + RESULT MAPPING
# ============================================================

def analyze_embedded_urls(message: str) -> Dict[str, Any]:
    """
    Analyze extracted URLs through the existing analyze_urls(message).

    Important:
    The existing URL analyzer accepts the entire message, extracts
    URLs internally and returns individual results under 'urls'.
    """

    urls = extract_urls(message)

    if not urls:
        return {
            "success": True,
            "analysis_status": "NO_URLS_FOUND",
            "total_urls": 0,
            "analyzed_urls": 0,
            "unknown_urls": 0,
            "overall_risk_score": 0,
            "overall_risk_level": LOW,
            "url_results": [],
            "security_findings": [],
            "error": None
        }

    try:

        analyzer = get_existing_url_analyzer()

        # Do not pass a URL list here.
        # Existing analyzer expects complete message text.
        raw_result = analyzer(message)

        if not isinstance(raw_result, (dict, list)):
            raise TypeError(
                "URL analyzer returned an unsupported response."
            )

        analyzer_results = extract_analyzer_results(raw_result)

        # Build a lookup using canonical URL keys.
        result_lookup = {}

        for item in analyzer_results:

            result_url = get_result_url(item)

            if not result_url:
                continue

            key = normalize_url_for_dedup(result_url)

            if key and key not in result_lookup:
                result_lookup[key] = item

        final_results = []

        for original_url in urls:

            key = normalize_url_for_dedup(original_url)

            matched_item = result_lookup.get(key)

            if matched_item is None:

                final_results.append(
                    unknown_url_result(
                        original_url,
                        "Extracted URL did not match any analyzer result."
                    )
                )

                continue

            # Invalid URLs are not treated as successfully verified.
            if matched_item.get("is_valid") is False:

                final_results.append(
                    unknown_url_result(
                        original_url,
                        "URL analyzer marked this URL invalid."
                    )
                )

                continue

            final_results.append(
                normalize_url_result(
                    matched_item,
                    original_url
                )
            )

        analyzed_count = sum(
            1 for item in final_results
            if item["analysis_status"] == "ANALYZED"
        )

        unknown_count = len(final_results) - analyzed_count

        analyzed_scores = [
            item["risk_score"]
            for item in final_results
            if item["analysis_status"] == "ANALYZED"
        ]

        overall_score = max(analyzed_scores, default=0)

        # Known HIGH/CRITICAL evidence must remain visible even
        # when another URL could not be analyzed.
        if overall_score >= HIGH_RISK_THRESHOLD:
            overall_level = get_risk_level(overall_score)

        elif unknown_count > 0:
            overall_level = UNKNOWN

        else:
            overall_level = get_risk_level(overall_score)

        all_findings = []

        for item in final_results:

            for finding in item.get("security_findings", []):

                if isinstance(finding, dict):

                    finding_copy = dict(finding)
                    finding_copy.setdefault(
                        "source_url",
                        item["url"]
                    )

                    all_findings.append(finding_copy)

                else:

                    all_findings.append({
                        "source_url": item["url"],
                        "finding": safe_text(finding)
                    })

        return {
            "success": unknown_count == 0,
            "analysis_status": (
                "COMPLETE" if unknown_count == 0 else "PARTIAL"
            ),
            "total_urls": len(urls),
            "analyzed_urls": analyzed_count,
            "unknown_urls": unknown_count,
            "overall_risk_score": overall_score,
            "overall_risk_level": overall_level,
            "url_results": final_results,
            "security_findings": all_findings,
            "raw_analyzer_result": raw_result,
            "error": None
        }

    except Exception as exc:

        logger.exception(
            "Embedded URL analysis failed: %s",
            exc
        )

        unknown_results = [
            unknown_url_result(
                url,
                f"URL analyzer unavailable: {type(exc).__name__}"
            )
            for url in urls
        ]

        return {
            "success": False,
            "analysis_status": "FAILED",
            "total_urls": len(urls),
            "analyzed_urls": 0,
            "unknown_urls": len(urls),
            "overall_risk_score": 0,
            "overall_risk_level": UNKNOWN,
            "url_results": unknown_results,
            "security_findings": [],
            "error": "Embedded URL security analysis unavailable."
        }


# ============================================================
# UNIFIED RISK FUSION
# ============================================================

def fuse_risk(
    message_risk: Dict[str, Any],
    url_risk: Dict[str, Any]
) -> Dict[str, Any]:

    message_score = max(0, min(100, safe_int(
        message_risk.get("risk_score", 0)
    )))

    url_score = max(0, min(100, safe_int(
        url_risk.get("overall_risk_score", 0)
    )))

    # Preserve the strongest engine score and add
    # a supporting contribution from the second engine.
    primary_score = max(message_score, url_score)
    supporting_score = min(message_score, url_score)

    supporting_contribution = round(supporting_score * 0.20)

    final_score = min(
        100,
        primary_score + supporting_contribution
    )

    message_level = normalize_risk_level(
        message_risk.get("risk_level"),
        message_score
    )

    url_level = normalize_risk_level(
        url_risk.get("overall_risk_level"),
        url_score
    )

    message_failed = not message_risk.get("success", False)

    unknown_urls = safe_int(
        url_risk.get("unknown_urls", 0)
    )

    if message_failed:
        final_level = UNKNOWN
    elif unknown_urls > 0 and final_score < HIGH_RISK_THRESHOLD:
        final_level = UNKNOWN
    else:
        final_level = get_risk_level(final_score)

    return {
        "message_risk_score": message_score,
        "message_risk_level": message_level,

        "url_risk_score": url_score,
        "url_risk_level": url_level,

        "primary_risk_score": primary_score,
        "supporting_risk_score": supporting_score,
        "supporting_contribution": supporting_contribution,

        "final_risk_score": final_score,
        "final_risk_level": final_level,

        "fusion_method": "MAXIMUM_RISK_WITH_20_PERCENT_SUPPORTING_CONTRIBUTION",
        "url_risk_preserved": url_score <= final_score,
        "url_analysis_incomplete": unknown_urls > 0,
        "message_analysis_failed": message_failed,
        "unknown_urls": unknown_urls
    }

# ============================================================
# FINDINGS CONSOLIDATION + DEDUPLICATION
# ============================================================

def deduplicate_findings(
    findings: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:

    unique = []
    seen = set()

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        key = (
            safe_text(finding.get("type")).casefold(),
            safe_text(finding.get("url")).casefold(),
            safe_text(finding.get("signal_type")).casefold(),
            safe_text(finding.get("indicator")).casefold(),
            safe_text(finding.get("matched_text")).casefold(),
            safe_text(finding.get("description")).casefold(),
            safe_text(finding.get("source_url")).casefold(),
            safe_text(finding.get("finding")).casefold()
        )

        if key in seen:
            continue

        seen.add(key)
        unique.append(finding)

    return unique


def build_findings(
    category_analysis: Dict[str, Any],
    url_analysis: Dict[str, Any],
    url_signals: Dict[str, Any],
    context: Dict[str, Any]
) -> List[Dict[str, Any]]:

    findings = []

    # Message taxonomy evidence.
    for category in category_analysis.get(
        "candidate_categories", []
    ):

        for indicator in category.get(
            "matched_indicators", []
        ):

            findings.append({
                "type": "MESSAGE_INDICATOR",
                "category": category.get("category_id"),
                "category_name": category.get("category_name"),
                "indicator": indicator.get("indicator"),
                "matched_text": indicator.get("matched_text"),
                "evidence_type": "TAXONOMY_INDICATOR"
            })

    # Structural URL evidence.
    for url_item in url_signals.get("url_signals", []):

        for signal in url_item.get("signals", []):

            findings.append({
                "type": "URL_SIGNAL",
                "url": url_item.get("url"),
                "signal_type": signal.get("type"),
                "severity": signal.get("severity"),
                "description": signal.get("description"),
                "evidence_type": "STRUCTURAL_URL_SIGNAL"
            })

    # Existing URL analyzer evidence.
    for url_result in url_analysis.get("url_results", []):

        for finding in url_result.get(
            "security_findings", []
        ):

            findings.append({
                "type": "URL_SECURITY_FINDING",
                "url": url_result.get("url"),
                "finding": (
                    finding if isinstance(finding, dict)
                    else safe_text(finding)
                ),
                "evidence_type": "URL_SECURITY_ANALYZER"
            })

    # Context information.
    if context.get("is_discussion"):

        findings.append({
            "type": "CONTEXT_SIGNAL",
            "signal": "DISCUSSION_OR_REPORT",
            "description": (
                "Message may be discussing or reporting a scam."
            )
        })

    if context.get("has_quoted_content"):

        findings.append({
            "type": "CONTEXT_SIGNAL",
            "signal": "QUOTED_CONTENT",
            "description": "Message contains quoted content."
        })

    if context.get("is_negated"):

        findings.append({
            "type": "CONTEXT_SIGNAL",
            "signal": "NEGATION_DETECTED",
            "description": (
                "Negation or safety context was detected."
            )
        })

    return deduplicate_findings(findings)


# ============================================================
# RECOMMENDATION ENGINE
# ============================================================

def generate_recommendation(
    risk_level: str,
    risk_score: int,
    url_analysis: Dict[str, Any],
    context: Dict[str, Any]
) -> str:

    unknown_urls = safe_int(
        url_analysis.get("unknown_urls", 0)
    )

    if risk_level == CRITICAL:

        return (
            "CRITICAL RISK: Do not interact with this message or its URLs. "
            "Do not share OTP, PIN, passwords, banking details or money. "
            "Verify the sender using an independently trusted channel."
        )

    if risk_level == HIGH:

        return (
            "HIGH RISK: Avoid clicking links, making payments, installing apps "
            "or sharing personal information. Independently verify the sender."
        )

    if risk_level == MEDIUM:

        return (
            "CAUTION: Suspicious indicators were detected. Verify the claim "
            "through the official website or customer support before acting."
        )

    if risk_level == UNKNOWN:

        return (
            "UNVERIFIED: Analysis could not fully validate this message or "
            "its URLs. Do not assume it is safe. Avoid clicking links or "
            "sharing sensitive information until independently verified."
        )

    if unknown_urls > 0:

        return (
            "LOW MESSAGE RISK, BUT URL ANALYSIS IS INCOMPLETE. "
            "Do not treat embedded links as verified safe."
        )

    if context.get("is_discussion"):

        return (
            "This message appears to contain scam-related discussion or "
            "reporting. Context was considered during analysis. "
            "Still verify any embedded URLs."
        )

    return (
        "No strong scam indicators were detected by the current analysis. "
        "This is not a guarantee of safety. Verify unexpected requests independently."
    )


# ============================================================
# MAIN UNIFIED ENGINE
# ============================================================

def analyze_message_intelligence(
    message: str
) -> Dict[str, Any]:

    # 1. Input validation.
    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    original_message = message.strip()

    if not original_message:

        return {
            "success": False,
            "error": "Empty message provided.",
            "engine": ENGINE_NAME,
            "engine_version": ENGINE_VERSION
        }

    if len(original_message) > MAX_MESSAGE_LENGTH:

        return {
            "success": False,
            "error": (
                f"Message exceeds maximum length "
                f"of {MAX_MESSAGE_LENGTH} characters."
            ),
            "engine": ENGINE_NAME,
            "engine_version": ENGINE_VERSION
        }

    # 2. Normalization.
    try:

        normalized_message = normalize_message(original_message)

        if not isinstance(normalized_message, str):
            normalized_message = safe_text(normalized_message)

        if not normalized_message.strip():
            normalized_message = original_message

    except Exception as exc:

        logger.exception("Message normalization failed: %s", exc)
        normalized_message = original_message

    # 3. Context analysis.
    context = analyze_message_context(normalized_message)

    # 4. Taxonomy analysis.
    category_analysis = detect_candidate_categories(
        normalized_message,
        context
    )

    # 5. Message risk.
    message_risk = analyze_message_risk(
        category_analysis,
        context
    )

    # 6. Extract URLs from original message.
    extracted_urls = extract_urls(original_message)

    # 7. Structural URL signals.
    url_signals = analyze_url_signals(extracted_urls)

    # 8. Existing URL analyzer.
    embedded_url_analysis = analyze_embedded_urls(
        original_message
    )

    # 9. Unified risk fusion.
    fusion = fuse_risk(
        message_risk,
        embedded_url_analysis
    )

    final_score = fusion["final_risk_score"]
    final_level = fusion["final_risk_level"]

    # 10. Unified findings.
    findings = build_findings(
        category_analysis,
        embedded_url_analysis,
        url_signals,
        context
    )

    # 11. Recommendation.
    recommendation = generate_recommendation(
        final_level,
        final_score,
        embedded_url_analysis,
        context
    )

    # 12. Taxonomy summary.
    try:
        taxonomy_summary = get_taxonomy_summary()
    except Exception:
        logger.exception("Taxonomy summary failed.")
        taxonomy_summary = {}

    # 13. Final response.
    return {
        "success": True,

        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "analysis_type": "UNIFIED_MESSAGE_URL_INTELLIGENCE",

        "input_type": "message",
        "original_message": original_message,
        "normalized_message": normalized_message,
        "message_length": len(original_message),

        # Final risk.
        "risk_score": final_score,
        "risk_level": final_level,

        # Risk breakdown.
        "message_risk_score": message_risk.get(
            "risk_score", 0
        ),
        "message_risk_level": message_risk.get(
            "risk_level", UNKNOWN
        ),
        "url_risk_score": embedded_url_analysis.get(
            "overall_risk_score", 0
        ),
        "url_risk_level": embedded_url_analysis.get(
            "overall_risk_level", UNKNOWN
        ),
        "risk_fusion": fusion,

        # Message intelligence.
        "context_analysis": context,
        "category_analysis": category_analysis,

        # URL intelligence.
        "extracted_urls": extracted_urls,
        "total_urls": len(extracted_urls),
        "url_analysis": url_signals,
        "embedded_url_security_analysis": embedded_url_analysis,

        # Findings.
        "findings": findings,
        "total_findings": len(findings),

        "total_matched_indicator_count": sum(
            category.get("matched_indicator_count", 0)
            for category in category_analysis.get(
                "candidate_categories", []
            )
        ),

        # Recommendation.
        "recommendation": recommendation,

        # Metadata.
        "taxonomy_summary": taxonomy_summary,

        # Analysis status.
        "message_analysis_success": message_risk.get(
            "success", False
        ),
        "url_analysis_status": embedded_url_analysis.get(
            "analysis_status", UNKNOWN
        ),
        "url_analysis_success": embedded_url_analysis.get(
            "success", False
        ),

        # Transparency.
        "limitations": [
            "This engine uses rule-based intelligence and heuristics.",
            "Risk score is not a calibrated probability of fraud.",
            "A LOW result does not guarantee that a message is legitimate.",
            "Unknown URL analysis is never considered verified safe.",
            "URL structural signals alone do not prove fraud.",
            "Sender identity and external reputation may not be independently verified."
        ]
    }


# ============================================================
# BACKWARD COMPATIBILITY
# ============================================================

def analyze_message(message: str) -> Dict[str, Any]:
    return analyze_message_intelligence(message)


# ============================================================
# ENGINE INFORMATION
# ============================================================

def get_engine_info() -> Dict[str, Any]:

    return {
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "status": "READY",

        "capabilities": [
            "message_analysis",
            "scam_taxonomy_detection",
            "context_analysis",
            "url_extraction",
            "multiple_url_analysis",
            "url_deduplication",
            "url_structural_signals",
            "embedded_url_security_analysis",
            "per_url_result_mapping",
            "unified_risk_fusion",
            "evidence_deduplication",
            "context_aware_detection",
            "fail_safe_unknown_url_state"
        ],

        "risk_thresholds": {
            "high": HIGH_RISK_THRESHOLD,
            "medium": MEDIUM_RISK_THRESHOLD,
            "low": f"Below {MEDIUM_RISK_THRESHOLD}"
        }
    }
