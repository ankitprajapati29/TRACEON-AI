
"""
TRACEON AI - Risk Assessment Engine
Version: 1.3.1

Rule-based risk assessment using:
1. Matched indicator severity
2. Category priority
3. Independent matched indicators
4. Independent suspicious categories
5. Message context
6. URL intelligence signals

Risk scores are heuristic, not calibrated fraud probabilities.
No trained ML model is used.
"""

from typing import Any


ENGINE_NAME = "TRACEON Risk Assessment Engine"
ENGINE_VERSION = "1.3.1"

MAX_RISK_SCORE = 100
HIGH_RISK_THRESHOLD = 60
MEDIUM_RISK_THRESHOLD = 30

PRIORITY_BASE_WEIGHTS = {
    "P1": 30,
    "P2": 25,
    "P3": 20,
    "P4": 15,
}

DEFAULT_CATEGORY_WEIGHT = 20

ADDITIONAL_INDICATOR_WEIGHT = 10
ADDITIONAL_CATEGORY_WEIGHT = 10


# Strong credential or payment indicators.
CRITICAL_INDICATORS = {
    "share your otp",
    "share your otp now",
    "enter your otp",
    "share your pin",
    "share your cvv",
    "share your verification code",
    "share your verification code now",
    "otp share karo",
    "otp bhejo",
    "otp साझा करें",
    "ओटीपी साझा करें",
    "enter upi pin for refund",
    "refund ke liye pin",
}


# Strong suspicious action indicators.
HIGH_RISK_INDICATORS = {
    "scan this qr code to receive",
    "scan this qr code to receive your cashback",
    "scan qr code to receive cashback",
    "scan this qr to receive cashback",
    "send money immediately",
    "send money to verify",
    "verify your upi account",
    "claim your reward immediately",
    "prevent your account from being blocked",
    "bank account will be blocked",
    "account will be blocked",
    "bank account block ho jayega",
    "account suspended",
    "digital arrest",
    "arrest warrant",

    # URL + account-threat combination.
    "account_threat_with_url",
}


def _safe_count(value: Any) -> int:
    """Return a valid non-negative integer."""

    if isinstance(value, bool) or not isinstance(value, int):
        return 0

    return max(value, 0)


def _get_priority_weight(category: dict[str, Any]) -> int:
    """Return category base weight using taxonomy priority."""

    priority = category.get("priority")

    if isinstance(priority, str):
        return PRIORITY_BASE_WEIGHTS.get(
            priority,
            DEFAULT_CATEGORY_WEIGHT,
        )

    category_id = category.get("category_id")

    legacy_weights = {
        "upi_payment": 30,
        "banking_financial": 30,
    }

    if isinstance(category_id, str):
        return legacy_weights.get(
            category_id,
            DEFAULT_CATEGORY_WEIGHT,
        )

    return DEFAULT_CATEGORY_WEIGHT


def _get_indicator_severity(
    matched_indicators: list[str],
) -> str:
    """Identify the strongest matched indicator severity."""

    normalized_indicators = {
        indicator.strip().casefold()
        for indicator in matched_indicators
        if isinstance(indicator, str)
    }

    if normalized_indicators & CRITICAL_INDICATORS:
        return "CRITICAL"

    if normalized_indicators & HIGH_RISK_INDICATORS:
        return "HIGH"

    if normalized_indicators:
        return "MEDIUM"

    return "NONE"


def _calculate_risk_score(
    candidates: list[dict[str, Any]],
) -> tuple[int, list[str]]:
    """Calculate severity-aware heuristic risk score."""

    if not candidates:
        return 0, []

    reasons: list[str] = []
    category_scores: list[int] = []

    for category in candidates:

        if not isinstance(category, dict):
            continue

        matched_indicators = category.get(
            "matched_indicators",
            [],
        )

        if not isinstance(matched_indicators, list):
            matched_indicators = []

        matched_count = _safe_count(
            category.get(
                "matched_indicator_count",
                len(matched_indicators),
            )
        )

        if matched_count <= 0:
            continue

        severity = _get_indicator_severity(
            matched_indicators
        )

        base_weight = _get_priority_weight(category)

        if severity == "CRITICAL":
            category_score = 80

        elif severity == "HIGH":
            category_score = 60

        else:
            additional_score = (
                max(matched_count - 1, 0)
                * ADDITIONAL_INDICATOR_WEIGHT
            )

            category_score = min(
                base_weight + additional_score,
                55,
            )

        category_score = min(
            category_score,
            MAX_RISK_SCORE,
        )

        category_scores.append(category_score)

        category_name = category.get(
            "category_name",
            category.get("category_id", "Unknown"),
        )

        reasons.append(
            f"{category_name}: {matched_count} indicator(s) "
            f"matched. Severity: {severity}."
        )

    if not category_scores:
        return 0, []

    risk_score = max(category_scores)

    additional_categories = max(
        len(category_scores) - 1,
        0,
    )

    if additional_categories:
        risk_score += (
            additional_categories
            * ADDITIONAL_CATEGORY_WEIGHT
        )

        reasons.append(
            f"{additional_categories} additional independent "
            "category/categories matched."
        )

    risk_score = min(
        risk_score,
        MAX_RISK_SCORE,
    )

    return risk_score, reasons


def _get_risk_level(risk_score: int) -> str:
    """Convert score into a preliminary risk level."""

    if risk_score >= HIGH_RISK_THRESHOLD:
        return "HIGH"

    if risk_score >= MEDIUM_RISK_THRESHOLD:
        return "MEDIUM"

    return "LOW"


def _recommendation(risk_level: str) -> str:

    if risk_level == "HIGH":
        return (
            "High-risk indicators were detected. Do not click "
            "suspicious links, share OTPs, disclose credentials, "
            "or transfer money. Verify the request through "
            "the organization's official website or contact number."
        )

    if risk_level == "MEDIUM":
        return (
            "Suspicious indicators were detected. Be cautious. "
            "Do not scan unknown payment QR codes or make payments "
            "without independently verifying the request."
        )

    return (
        "No strong configured risk signal was identified. "
        "This does not guarantee safety. Never share OTPs, "
        "passwords, or sensitive banking information."
    )


def _build_result(
    risk_level: str,
    risk_score: int,
    status: str,
    recommendation: str,
    reasons: list[str],
) -> dict[str, Any]:

    return {
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "assessment_status": status,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "reasons": reasons,
        "recommendation": recommendation,
        "limitations": [
            "Risk score is based on predefined heuristic rules.",
            "Risk score is not a calibrated fraud probability.",
            "Category weights are manually configured.",
            "A risk level does not confirm that a message is fraudulent.",
            "Unknown scam patterns may not be detected.",
            "URL pattern matching does not verify website reputation.",
            "HTTPS does not guarantee that a website is legitimate.",
            "Human review and additional intelligence may improve accuracy.",
            "No trained machine learning classifier is used.",
        ],
    }


def assess_risk(
    category_analysis: dict[str, Any],
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:

    if not isinstance(category_analysis, dict):
        raise TypeError(
            "category_analysis must be a dictionary"
        )

    if context is None:
        context = {}

    if not isinstance(context, dict):
        raise TypeError(
            "context must be a dictionary"
        )

    candidates = category_analysis.get(
        "candidate_categories",
        [],
    )

    suppressed = category_analysis.get(
        "suppressed_candidate_categories",
        [],
    )

    if not isinstance(candidates, list):
        candidates = []

    if not isinstance(suppressed, list):
        suppressed = []

    context_type = context.get(
        "context_type",
        "active_or_unknown",
    )

    # CASE 1: Context-filtered indicators.
    if not candidates and suppressed:
        return _build_result(
            risk_level="REVIEW",
            risk_score=0,
            status="CONTEXT_FILTERED",
            recommendation=(
                "Potential suspicious indicators were found, "
                "but context filtering suppressed them. "
                "Review the original message manually."
            ),
            reasons=[
                "Potential suspicious indicators were detected.",
                "Context filtering suppressed active candidates.",
                "This result does not establish that the message is safe.",
            ],
        )

    # CASE 2: No indicators.
    if not candidates:
        return _build_result(
            risk_level="LOW",
            risk_score=0,
            status="NO_INDICATORS_FOUND",
            recommendation=(
                "No configured suspicious indicators were found. "
                "This does not guarantee that the message is safe."
            ),
            reasons=[
                "No active taxonomy or URL indicators matched."
            ],
        )

    # CASE 3: Calculate risk.
    risk_score, reasons = _calculate_risk_score(
        candidates
    )

    # CASE 4: Discussion or report context.
    if context_type == "discussion_or_report":
        reasons.extend([
            "The message appears to describe or report suspicious content.",
            "Original sender intent cannot be established automatically.",
        ])

        return _build_result(
            risk_level="REVIEW",
            risk_score=risk_score,
            status="CONTEXTUAL_REVIEW",
            recommendation=(
                "Review the reported message separately. "
                "Verify the original sender and surrounding context. "
                "Detected indicators are not proof of fraud."
            ),
            reasons=reasons,
        )

    # CASE 5: Quoted content.
    if context_type == "quoted_content":
        reasons.append(
            "Suspicious content appears inside a quoted segment."
        )

        return _build_result(
            risk_level="REVIEW",
            risk_score=risk_score,
            status="CONTEXTUAL_REVIEW",
            recommendation=(
                "Inspect the quoted message and its surrounding context. "
                "Verify the original sender before taking action."
            ),
            reasons=reasons,
        )

    # CASE 6: Active or unknown context.
    risk_level = _get_risk_level(
        risk_score
    )

    return _build_result(
        risk_level=risk_level,
        risk_score=risk_score,
        status="PRELIMINARY_ASSESSMENT",
        recommendation=_recommendation(
            risk_level
        ),
        reasons=reasons,
    )
