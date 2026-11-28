"""
TRACEON AI - Central Intelligence Engine
========================================

Responsibilities:
- Multi-module result ingestion
- Evidence normalization
- Evidence deduplication
- Cross-signal correlation
- Threat pattern recognition
- Confidence estimation
- Explainable intelligence reporting

This module DOES NOT perform final risk scoring.
Final risk scoring belongs to risk_engine.py.
"""

from __future__ import annotations

import re
import hashlib
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime, timezone


ENGINE_NAME = "TRACEON AI Intelligence Engine"
ENGINE_VERSION = "1.0.0"


# =========================================================
# CONSTANTS
# =========================================================

SEVERITY_ORDER = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

KNOWN_SOURCES = {
    "message_analyzer",
    "url_analyzer",
    "advanced_url_analyzer",
    "infrastructure_intelligence",
    "web_inspector",
    "qr_analyzer",
    "apk_analyzer",
    "document_analyzer",
    "image_analyzer",
    "unknown",
}

CATEGORY_ALIASES = {
    "phishing": "phishing",
    "credential_theft": "credential_theft",
    "credential_harvesting": "credential_theft",
    "otp_theft": "credential_theft",
    "financial_fraud": "financial_fraud",
    "payment_fraud": "financial_fraud",
    "impersonation": "impersonation",
    "brand_impersonation": "impersonation",
    "malicious_redirect": "malicious_redirect",
    "suspicious_redirect": "malicious_redirect",
    "malware": "malware",
    "suspicious_download": "malware",
    "social_engineering": "social_engineering",
    "suspicious_url": "suspicious_url",
    "suspicious_domain": "suspicious_domain",
    "suspicious_infrastructure": "suspicious_infrastructure",
}


# =========================================================
# UTILITIES
# =========================================================

def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _safe_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value

    if isinstance(value, tuple):
        return list(value)

    if value is None:
        return []

    return [value]


def _clean_text(value: Any, max_length: int = 2000) -> str:
    if value is None:
        return ""

    try:
        text = str(value).strip()
    except Exception:
        return ""

    return text[:max_length]


def _normalize_name(value: Any) -> str:
    text = _clean_text(value, 200).lower()

    text = re.sub(r"[\s\-]+", "_", text)
    text = re.sub(r"[^a-z0-9_]", "", text)

    return text.strip("_")


def _normalize_severity(value: Any) -> str:
    if isinstance(value, (int, float)):
        if value >= 90:
            return "critical"
        if value >= 70:
            return "high"
        if value >= 40:
            return "medium"
        if value > 0:
            return "low"

        return "info"

    severity = _normalize_name(value)

    aliases = {
        "very_high": "critical",
        "severe": "critical",
        "moderate": "medium",
        "warning": "medium",
        "suspicious": "medium",
        "danger": "high",
        "safe": "info",
        "none": "info",
        "unknown": "info",
    }

    severity = aliases.get(severity, severity)

    if severity not in SEVERITY_ORDER:
        return "info"

    return severity


def _normalize_confidence(value: Any) -> Optional[float]:
    if value is None:
        return None

    try:
        confidence = float(value)
    except (ValueError, TypeError):
        return None

    # Accept either 0-1 or 0-100 scale.
    if confidence > 1:
        confidence /= 100.0

    return max(0.0, min(1.0, confidence))


def _hash_evidence(
    source: str,
    category: str,
    indicator: str,
    description: str,
) -> str:
    raw = "|".join(
        [
            source.lower().strip(),
            category.lower().strip(),
            indicator.lower().strip(),
            description.lower().strip(),
        ]
    )

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _safe_extract_text(value: Any) -> str:
    if isinstance(value, str):
        return value

    if isinstance(value, dict):
        for key in ("description", "message", "detail", "value", "text"):
            if value.get(key):
                return _clean_text(value[key])

    return ""


# =========================================================
# CATEGORY NORMALIZATION
# =========================================================

def normalize_category(value: Any) -> str:
    category = _normalize_name(value)

    if not category:
        return "general"

    return CATEGORY_ALIASES.get(category, category)


# =========================================================
# SOURCE NORMALIZATION
# =========================================================

def normalize_source(value: Any) -> str:
    source = _normalize_name(value)

    aliases = {
        "message": "message_analyzer",
        "message_detection": "message_analyzer",
        "message_detector": "message_analyzer",

        "url": "url_analyzer",
        "advanced_url": "advanced_url_analyzer",

        "infrastructure": "infrastructure_intelligence",
        "infra": "infrastructure_intelligence",

        "website": "web_inspector",
        "web": "web_inspector",

        "qr": "qr_analyzer",
        "apk": "apk_analyzer",
        "document": "document_analyzer",
        "image": "image_analyzer",

        "phase_2_brand_impersonation": "advanced_url_analyzer",
        "phase_3_1_url_structure": "url_analyzer",
        "phase_3_2_attack_patterns": "advanced_url_analyzer",
        "phase_3_3_advanced_analysis": "advanced_url_analyzer",
        "phase_3_4_infrastructure": "infrastructure_intelligence",
        "phase_3_5_reputation": "url_analyzer",
        "phase_3_6_web_inspection": "web_inspector",
    }

    source = aliases.get(source, source)

    if source not in KNOWN_SOURCES:
        return "unknown"

    return source


# =========================================================
# EVIDENCE NORMALIZATION
# =========================================================

def normalize_evidence(
    item: Any,
    source: str,
    default_category: str = "general",
) -> Optional[Dict[str, Any]]:
    """
    Convert heterogeneous scanner findings into a common format.
    """

    if isinstance(item, str):
        item = {
            "description": item,
            "indicator": item,
        }

    if not isinstance(item, dict):
        return None

    description = _clean_text(
        item.get("description")
        or item.get("message")
        or item.get("detail")
        or item.get("reason")
        or item.get("finding")
        or item.get("value")
        or item.get("indicator")
        or item.get("name"),
        2000,
    )

    indicator = _clean_text(
        item.get("indicator")
        or item.get("type")
        or item.get("name")
        or item.get("rule")
        or item.get("pattern")
        or item.get("value"),
        300,
    )

    category = normalize_category(
        item.get("category")
        or item.get("threat_type")
        or item.get("type")
            if item.get("category")
            or item.get("threat_type")
        else default_category
    )

    severity = _normalize_severity(
        item.get("severity")
        or item.get("level")
        or item.get("risk")
    )

    confidence = _normalize_confidence(
        item.get("confidence")
        or item.get("certainty")
    )

    if not description and not indicator:
        return None

    if not description:
        description = indicator

    if not indicator:
        indicator = category

    evidence_id = _hash_evidence(
        source=source,
        category=category,
        indicator=indicator,
        description=description,
    )

    return {
        "evidence_id": evidence_id,
        "source": source,
        "category": category,
        "indicator": indicator,
        "description": description,
        "severity": severity,
        "confidence": confidence,
        "observed": True,
    }


# =========================================================
# SCANNER INPUT EXTRACTION
# =========================================================

def _extract_findings(
    module_name: str,
    result: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Extract findings from common scanner output structures.
    """

    source = normalize_source(module_name)
    findings: List[Dict[str, Any]] = []

    possible_keys = [
        "evidence",
        "findings",
        "indicators",
        "detections",
        "alerts",
        "threats",
        "suspicious_items",
    ]

    for key in possible_keys:
        values = _safe_list(result.get(key))

        for value in values:
            normalized = normalize_evidence(
                value,
                source=source,
                default_category=key,
            )

            if normalized:
                findings.append(normalized)

    # -----------------------------------------------------
    # Message analyzer specific fields
    # -----------------------------------------------------

    matches = _safe_dict(
        result.get("suspicious_content_matches")
    )

    for category, match_data in matches.items():
        if isinstance(match_data, list):
            descriptions = match_data
        else:
            descriptions = [match_data]

        for description in descriptions:
            normalized = normalize_evidence(
                {
                    "category": category,
                    "indicator": category,
                    "description": _safe_extract_text(description),
                    "severity": "medium",
                },
                source,
                category,
            )

            if normalized:
                findings.append(normalized)

    categories = _safe_list(
        result.get("suspicious_content_categories")
    )

    for category in categories:
        normalized = normalize_evidence(
            {
                "category": category,
                "indicator": category,
                "description": f"Suspicious content category detected: {category}",
                "severity": "medium",
            },
            source,
            "suspicious_content",
        )

        if normalized:
            findings.append(normalized)

    # -----------------------------------------------------
    # Web inspector specific findings
    # -----------------------------------------------------

    forms = _safe_dict(result.get("forms"))

    for form_finding in _safe_list(forms.get("findings")):
        normalized = normalize_evidence(
            form_finding,
            source,
            "web_form",
        )

        if normalized:
            findings.append(normalized)

    scripts = _safe_dict(result.get("scripts"))

    for script_indicator in _safe_list(scripts.get("indicators")):
        normalized = normalize_evidence(
            script_indicator,
            source,
            "script_analysis",
        )

        if normalized:
            findings.append(normalized)

    inline_script_analysis = _safe_list(
        scripts.get("inline_script_analysis")
    )

    for script_item in inline_script_analysis:
        normalized = normalize_evidence(
            script_item,
            source,
            "inline_script",
        )

        if normalized:
            findings.append(normalized)

    # -----------------------------------------------------
    # Redirect intelligence
    # -----------------------------------------------------

    redirects = _safe_dict(result.get("redirects"))

    if redirects.get("redirect_loop"):
        findings.append(
            normalize_evidence(
                {
                    "category": "redirect_behavior",
                    "indicator": "redirect_loop",
                    "description": "Redirect loop detected during website inspection.",
                    "severity": "medium",
                },
                source,
                "redirect_behavior",
            )
        )

    if redirects.get("cross_domain_redirect"):
        findings.append(
            normalize_evidence(
                {
                    "category": "redirect_behavior",
                    "indicator": "cross_domain_redirect",
                    "description": "Cross-domain redirect observed.",
                    "severity": "low",
                },
                source,
                "redirect_behavior",
            )
        )

    if redirects.get("redirect_limit_reached"):
        findings.append(
            normalize_evidence(
                {
                    "category": "redirect_behavior",
                    "indicator": "redirect_limit_reached",
                    "description": "Redirect inspection reached its configured limit.",
                    "severity": "info",
                },
                source,
                "redirect_behavior",
            )
        )

    # -----------------------------------------------------
    # Infrastructure intelligence
    # -----------------------------------------------------

    infrastructure = _safe_dict(
        result.get("infrastructure")
        or result.get("infrastructure_intelligence")
    )

    for key in (
        "findings",
        "indicators",
        "alerts",
    ):
        for value in _safe_list(infrastructure.get(key)):
            normalized = normalize_evidence(
                value,
                source,
                "infrastructure",
            )

            if normalized:
                findings.append(normalized)

    return findings


# =========================================================
# DEDUPLICATION
# =========================================================

def deduplicate_evidence(
    evidence: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Remove duplicate evidence while retaining source information.
    """

    deduplicated: Dict[str, Dict[str, Any]] = {}

    for item in evidence:
        if not item:
            continue

        key = (
            _normalize_name(item.get("category")),
            _normalize_name(item.get("indicator")),
            _clean_text(item.get("description")).lower(),
        )

        key_hash = hashlib.sha256(
            repr(key).encode("utf-8")
        ).hexdigest()[:24]

        if key_hash not in deduplicated:
            new_item = dict(item)
            new_item["evidence_id"] = key_hash
            new_item["sources"] = [item.get("source", "unknown")]
            deduplicated[key_hash] = new_item
            continue

        existing = deduplicated[key_hash]

        source = item.get("source", "unknown")

        if source not in existing["sources"]:
            existing["sources"].append(source)

        # Keep the highest severity observed.
        old_severity = existing.get("severity", "info")
        new_severity = item.get("severity", "info")

        if SEVERITY_ORDER.get(new_severity, 1) > SEVERITY_ORDER.get(
            old_severity, 1
        ):
            existing["severity"] = new_severity

        # Preserve strongest available confidence.
        old_confidence = existing.get("confidence")
        new_confidence = item.get("confidence")

        if new_confidence is not None:
            if old_confidence is None or new_confidence > old_confidence:
                existing["confidence"] = new_confidence

    return list(deduplicated.values())


# =========================================================
# CROSS-SIGNAL CORRELATION
# =========================================================


def correlate_evidence(
    evidence: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Correlate actionable security evidence.
    Informational and low-severity observations cannot independently
    trigger threat correlations.
    """

    severity_rank = {
        "info": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    actionable = []

    for item in evidence:
        if not isinstance(item, dict):
            continue

        severity = _normalize_severity(item.get("severity"))

        if severity_rank.get(severity, 0) < 2:
            continue

        confidence = item.get("confidence")

        if isinstance(confidence, (int, float)) and confidence < 0.50:
            continue

        actionable.append(item)

    if not actionable:
        return []

    correlations = []

    def get_categories(items):
        return {
            normalize_category(item.get("category"))
            for item in items
            if item.get("category")
        }

    def get_sources(items):
        return {
            source
            for item in items
            for source in item.get(
                "sources",
                [item.get("source", "unknown")],
            )
            if source and source != "unknown"
        }

    def correlation_severity(items):
        strong_count = sum(
            1
            for item in items
            if severity_rank.get(
                _normalize_severity(item.get("severity")), 0
            ) >= 3
        )

        return "high" if strong_count >= 2 else "medium"

    def add_correlation(pattern, items, description, confidence):
        correlations.append({
            "pattern": pattern,
            "severity": correlation_severity(items),
            "confidence": confidence,
            "matched_signals": sorted(get_categories(items)),
            "description": description,
        })

    categories = get_categories(actionable)

    # Phishing correlation
    phishing_signals = {
        "phishing",
        "credential_theft",
        "impersonation",
        "suspicious_url",
    }

    matched = phishing_signals.intersection(categories)

    if len(matched) >= 2:
        selected = [
            item for item in actionable
            if normalize_category(item.get("category")) in matched
        ]

        add_correlation(
            "potential_phishing_campaign",
            selected,
            "Multiple actionable phishing-related indicators detected.",
            0.75,
        )

    # Credential harvesting correlation
    credential_signals = {
        "credential_theft",
        "otp_request",
        "password_collection",
        "login_form",
        "credential_harvesting",
    }

    matched = credential_signals.intersection(categories)

    if len(matched) >= 2:
        selected = [
            item for item in actionable
            if normalize_category(item.get("category")) in matched
        ]

        add_correlation(
            "credential_harvesting_behavior",
            selected,
            "Multiple actionable credential collection signals detected.",
            0.80,
        )

    # Financial fraud correlation
    financial_signals = {
        "financial_fraud",
        "payment_fraud",
        "suspicious_payment",
        "money_transfer",
    }

    matched = financial_signals.intersection(categories)

    if len(matched) >= 2:
        selected = [
            item for item in actionable
            if normalize_category(item.get("category")) in matched
        ]

        add_correlation(
            "financial_fraud_behavior",
            selected,
            "Multiple actionable financial fraud indicators detected.",
            0.75,
        )

    # Multi-source confirmation
    sources = get_sources(actionable)

    if len(sources) >= 2 and len(actionable) >= 2:
        correlations.append({
            "pattern": "multi_source_confirmation",
            "severity": "medium",
            "confidence": min(
                0.95,
                0.55 + (0.10 * len(sources)),
            ),
            "matched_signals": sorted(sources),
            "description": (
                "Multiple independent sources reported actionable "
                "security evidence. Corroboration does not independently "
                "prove malicious activity."
            ),
        })

    # Redirect + suspicious URL correlation
    redirect_items = [
        item for item in actionable
        if "redirect" in _normalize_name(item.get("indicator"))
        or "redirect" in _normalize_name(item.get("category"))
    ]

    url_items = [
        item for item in actionable
        if any(
            keyword in _normalize_name(item.get("category"))
            for keyword in ("url", "domain", "phishing")
        )
    ]

    if redirect_items and url_items:
        selected = redirect_items + url_items

        add_correlation(
            "suspicious_url_redirect_chain",
            selected,
            "Actionable URL-related evidence and redirect behavior "
            "were observed together.",
            0.70,
        )

    return correlations



# =========================================================
# THREAT PATTERN RECOGNITION
# =========================================================

def detect_threat_patterns(
    evidence: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Convert evidence and correlations into descriptive patterns.
    This is pattern detection, not final risk scoring.
    """

    patterns: List[Dict[str, Any]] = []

    for correlation in correlations:
        patterns.append(
            {
                "type": correlation.get("pattern"),
                "severity": correlation.get("severity"),
                "confidence": correlation.get("confidence"),
                "description": correlation.get("description"),
                "evidence_signals": correlation.get("matched_signals", []),
                "source": "correlation_engine",
            }
        )

    # Evidence-based direct patterns
    pattern_map = {
        "phishing": "potential_phishing",
        "credential_theft": "credential_theft",
        "financial_fraud": "financial_fraud",
        "impersonation": "impersonation",
        "malware": "possible_malware_delivery",
        "malicious_redirect": "malicious_redirect_behavior",
    }

    detected_categories = {
        normalize_category(item.get("category"))
        for item in evidence
    }

    for category, pattern_name in pattern_map.items():
        if category in detected_categories:
            patterns.append(
                {
                    "type": pattern_name,
                    "severity": "medium",
                    "confidence": 0.60,
                    "description": (
                        f"Evidence associated with {pattern_name.replace('_', ' ')} "
                        "was detected."
                    ),
                    "evidence_signals": [category],
                    "source": "evidence_analysis",
                }
            )

    # Deduplicate patterns
    seen = set()
    unique_patterns = []

    for pattern in patterns:
        key = pattern.get("type")

        if key in seen:
            continue

        seen.add(key)
        unique_patterns.append(pattern)

    return unique_patterns


# =========================================================
# CONFIDENCE ESTIMATION
# =========================================================

def calculate_intelligence_confidence(
    evidence: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
    sources_used: List[str],
) -> float:
    """
    Estimate confidence in the collected intelligence.

    This is NOT the final threat risk score.
    """

    if not evidence:
        return 0.0

    confidence_values = [
        item["confidence"]
        for item in evidence
        if isinstance(item.get("confidence"), (int, float))
    ]

    if confidence_values:
        evidence_confidence = sum(confidence_values) / len(
            confidence_values
        )
    else:
        # Neutral confidence when source modules did not provide it.
        evidence_confidence = 0.50

    evidence_factor = min(len(evidence) / 5.0, 1.0)

    source_factor = min(len(sources_used) / 3.0, 1.0)

    correlation_factor = min(len(correlations) / 3.0, 1.0)

    result = (
        (evidence_confidence * 0.50)
        + (evidence_factor * 0.20)
        + (source_factor * 0.20)
        + (correlation_factor * 0.10)
    )

    return round(max(0.0, min(1.0, result)), 4)


# =========================================================
# SUMMARY GENERATION
# =========================================================

def generate_intelligence_summary(
    evidence: List[Dict[str, Any]],
    patterns: List[Dict[str, Any]],
    sources_used: List[str],
) -> str:
    if not evidence:
        return (
            "No actionable suspicious evidence was provided to the "
            "intelligence engine. This does not establish that the "
            "target is safe."
        )

    pattern_names = [
        item.get("type", "").replace("_", " ")
        for item in patterns
        if item.get("type")
    ]

    high_severity_count = sum(
        1
        for item in evidence
        if item.get("severity") in ("high", "critical")
    )

    parts = []

    parts.append(
        f"Analyzed {len(evidence)} unique evidence item(s) "
        f"from {len(sources_used)} source module(s)."
    )

    if pattern_names:
        parts.append(
            "Detected intelligence patterns: "
            + ", ".join(sorted(set(pattern_names)))
            + "."
        )

    if high_severity_count:
        parts.append(
            f"{high_severity_count} evidence item(s) were marked "
            "high or critical severity by their source."
        )

    parts.append(
        "Findings represent collected evidence and patterns, "
        "not a final risk verdict."
    )

    return " ".join(parts)


# =========================================================
# LIMITATIONS
# =========================================================

def generate_limitations(
    module_results: Dict[str, Any],
    sources_used: List[str],
) -> List[str]:
    limitations = []

    expected_sources = {
        "message_analyzer",
        "url_analyzer",
        "advanced_url_analyzer",
        "infrastructure_intelligence",
        "web_inspector",
    }

    missing_sources = sorted(
        expected_sources - set(sources_used)
    )

    if missing_sources:
        limitations.append(
            "Not all core analysis sources were supplied: "
            + ", ".join(missing_sources)
            + "."
        )

    for module_name, result in module_results.items():
        if not isinstance(result, dict):
            limitations.append(
                f"{module_name}: result format was not a dictionary."
            )
            continue

        if result.get("success") is False:
            limitations.append(
                f"{module_name}: analysis reported failure."
            )

        if result.get("error"):
            limitations.append(
                f"{module_name}: an error was reported."
            )

        if result.get("enabled") is False:
            limitations.append(
                f"{module_name}: module was disabled."
            )

    if not module_results:
        limitations.append(
            "No module results were provided."
        )

    return limitations


# =========================================================
# MAIN ENGINE
# =========================================================

def analyze_intelligence(
    module_results: Optional[Dict[str, Any]] = None,
    target: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Main intelligence engine entry point.

    Example:
        analyze_intelligence({
            "message_analyzer": message_result,
            "url_analyzer": url_result,
            "web_inspector": web_result,
        })
    """

    module_results = module_results or {}

    all_evidence: List[Dict[str, Any]] = []
    sources_used: List[str] = []
    module_status: Dict[str, Any] = {}

    # -----------------------------------------------------
    # 1. Ingest module results
    # -----------------------------------------------------

    for module_name, raw_result in module_results.items():
        source = normalize_source(module_name)

        if not isinstance(raw_result, dict):
            module_status[module_name] = {
                "status": "invalid_result",
                "evidence_count": 0,
            }
            continue

        # Don't count a failed module as a valid intelligence source.
        if raw_result.get("success") is False:
            module_status[module_name] = {
                "status": "failed",
                "evidence_count": 0,
                "error": _clean_text(raw_result.get("error"), 500),
            }
            continue

        if raw_result.get("enabled") is False:
            module_status[module_name] = {
                "status": "disabled",
                "evidence_count": 0,
            }
            continue

        # Unwrap scanner response wrapper before evidence extraction.
        scanner_data = raw_result.get("data")

        if isinstance(scanner_data, dict):
            extraction_result = dict(raw_result)
            extraction_result.update(scanner_data)
        else:
            extraction_result = raw_result

        extracted = _extract_findings(
            module_name,
            extraction_result,
        )

        all_evidence.extend(extracted)

        if extracted or raw_result.get("success") is True:
            if source not in sources_used:
                sources_used.append(source)

        module_status[module_name] = {
            "status": "processed",
            "evidence_count": len(extracted),
        }

    # -----------------------------------------------------
    # 2. Normalize and deduplicate
    # -----------------------------------------------------

    unique_evidence = deduplicate_evidence(all_evidence)

    # -----------------------------------------------------
    # 3. Cross-source correlation
    # -----------------------------------------------------

    correlations = correlate_evidence(
        unique_evidence
    )

    # -----------------------------------------------------
    # 4. Threat pattern detection
    # -----------------------------------------------------

    threat_patterns = detect_threat_patterns(
        unique_evidence,
        correlations,
    )

    # -----------------------------------------------------
    # 5. Confidence estimation
    # -----------------------------------------------------

    confidence = calculate_intelligence_confidence(
        unique_evidence,
        correlations,
        sources_used,
    )

    # -----------------------------------------------------
    # 6. Summary
    # -----------------------------------------------------

    summary = generate_intelligence_summary(
        unique_evidence,
        threat_patterns,
        sources_used,
    )

    # -----------------------------------------------------
    # 7. Limitations
    # -----------------------------------------------------

    limitations = generate_limitations(
        module_results,
        sources_used,
    )

    # -----------------------------------------------------
    # 8. Final output
    # -----------------------------------------------------

    return {
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "timestamp": _utc_timestamp(),
        "success": True,
        "target": target,
        "intelligence_status": (
            "completed" if module_results else "no_data"
        ),
        "sources_used": sources_used,
        "module_status": module_status,
        "evidence_count": len(unique_evidence),
        "evidence": unique_evidence,
        "correlated_findings": correlations,
        "threat_patterns": threat_patterns,
        "confidence": confidence,
        "intelligence_summary": summary,
        "limitations": limitations,
        "note": (
            "This engine generates intelligence and evidence correlation. "
            "Final risk scoring must be performed by TRACEON AI's "
            "central risk engine."
        ),
    }


# =========================================================
# ALIAS
# =========================================================

def run_intelligence_engine(
    module_results: Optional[Dict[str, Any]] = None,
    target: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Alias for external integrations.
    """

    return analyze_intelligence(
        module_results=module_results,
        target=target,
    )


# =========================================================
# SELF TEST
# =========================================================

if __name__ == "__main__":
    import json

    sample_modules = {
        "message_analyzer": {
            "success": True,
            "risk_level": "HIGH",
            "suspicious_content_categories": [
                "financial_fraud",
                "credential_theft",
            ],
            "suspicious_content_matches": {
                "financial_fraud": [
                    "Urgent payment requested"
                ],
                "credential_theft": [
                    "OTP requested"
                ],
            },
        },

        "url_analyzer": {
            "success": True,
            "indicators": [
                {
                    "category": "suspicious_url",
                    "indicator": "suspicious_url",
                    "description": "URL contains suspicious characteristics",
                    "severity": "medium",
                    "confidence": 0.75,
                }
            ],
        },

        "web_inspector": {
            "success": True,
            "redirects": {
                "redirect_loop": False,
                "cross_domain_redirect": True,
                "redirect_limit_reached": False,
            },
            "forms": {
                "findings": [
                    {
                        "category": "credential_theft",
                        "indicator": "login_form",
                        "description": "Credential collection form detected",
                        "severity": "high",
                        "confidence": 0.85,
                    }
                ]
            },
        },

        "infrastructure_intelligence": {
            "success": True,
            "indicators": [
                {
                    "category": "suspicious_infrastructure",
                    "indicator": "suspicious_host",
                    "description": "Infrastructure observation requires review",
                    "severity": "medium",
                }
            ],
        },
    }

    result = analyze_intelligence(
        module_results=sample_modules,
        target="demo-target",
    )

    print(
        json.dumps(
            result,
            indent=2,
            ensure_ascii=False,
        )
    )