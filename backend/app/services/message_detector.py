"""
SAFETRACE / TRACEON AI
Message Detector - Compatibility Layer

This module no longer contains independent detection rules.

All detection and intelligence processing is handled by:
    app.services.message_detection.engine

Version: 2.0.0
"""

from __future__ import annotations

from typing import Any, Dict

from app.services.message_detection.engine import (
    analyze_message_intelligence,
    get_risk_level,
)


# ============================================================
# MODULE INFORMATION
# ============================================================

ENGINE_NAME = "SAFETRACE Unified Intelligence Engine"
ENGINE_VERSION = "2.0.0"


# ============================================================
# MAIN MESSAGE ANALYSIS
# ============================================================

def analyze_message(message: str) -> Dict[str, Any]:
    """
    Backward-compatible message detection interface.

    Delegates all analysis to the unified intelligence engine.
    """

    result = analyze_message_intelligence(message)

    if not result.get("success"):
        return result

    risk_assessment = {
        "risk_score": result.get("risk_score", 0),
        "risk_level": result.get("risk_level", "UNKNOWN"),
        "recommendation": result.get("recommendation", ""),
        "message_risk_score": result.get(
            "message_risk_score", 0
        ),
        "url_risk_score": result.get(
            "url_risk_score", 0
        ),
    }

    return {
        # Core status
        "success": result.get("success", False),

        # Risk
        "risk_score": result.get("risk_score", 0),
        "risk_level": result.get("risk_level", "UNKNOWN"),

        # Risk breakdown
        "message_risk_score": result.get(
            "message_risk_score", 0
        ),
        "url_risk_score": result.get(
            "url_risk_score", 0
        ),

        # Findings
        "findings": result.get("findings", []),
        "total_indicators": result.get(
            "total_matched_indicator_count", 0
        ),
        "total_findings": result.get(
            "total_findings", 0
        ),

        # URL compatibility
        "url_analysis": result.get(
            "embedded_url_security_analysis", {}
        ),
        "url_findings": result.get(
            "embedded_url_security_analysis", {}
        ).get("security_findings", []),
        "total_urls": result.get("total_urls", 0),

        # Context
        "context_analysis": result.get(
            "context_analysis", {}
        ),

        # Categories
        "category_analysis": result.get(
            "category_analysis", {}
        ),

        # Risk assessment compatibility
        "risk_assessment": risk_assessment,

        # Recommendation
        "recommendation": result.get(
            "recommendation", ""
        ),

        # Engine
        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "analysis_type": "UNIFIED_MESSAGE_URL_INTELLIGENCE",

        # Original unified response
        "intelligence": result,
    }


# ============================================================
# URL ANALYSIS COMPATIBILITY
# ============================================================

def analyze_message_urls(message: str) -> Dict[str, Any]:
    """
    Extract URL intelligence from a message.

    Uses the unified engine. No independent URL analyzer.
    """

    result = analyze_message_intelligence(message)

    if not result.get("success"):
        return {
            "success": False,
            "total_urls": 0,
            "url_results": [],
            "overall_risk_score": 0,
            "overall_risk_level": "UNKNOWN",
            "error": result.get("error"),
        }

    url_analysis = result.get(
        "embedded_url_security_analysis", {}
    )

    return {
        "success": url_analysis.get("success", False),
        "total_urls": url_analysis.get("total_urls", 0),
        "analyzed_urls": url_analysis.get(
            "analyzed_urls", 0
        ),
        "unknown_urls": url_analysis.get(
            "unknown_urls", 0
        ),
        "url_results": url_analysis.get(
            "url_results", []
        ),
        "security_findings": url_analysis.get(
            "security_findings", []
        ),
        "overall_risk_score": url_analysis.get(
            "overall_risk_score", 0
        ),
        "overall_risk_level": url_analysis.get(
            "overall_risk_level", "UNKNOWN"
        ),
        "analysis_status": url_analysis.get(
            "analysis_status", "UNKNOWN"
        ),
        "error": url_analysis.get("error"),
    }


# ============================================================
# RISK COMPATIBILITY
# ============================================================

def calculate_combined_risk(
    message_risk_score: int,
    url_risk_score: int
) -> Dict[str, Any]:
    """
    Legacy risk fusion interface.

    Uses maximum severity preservation.
    URL risk cannot be diluted by message risk.
    """

    message_score = max(
        0,
        min(100, int(message_risk_score))
    )

    url_score = max(
        0,
        min(100, int(url_risk_score))
    )

    combined_score = max(
        message_score,
        url_score
    )

    return {
        "message_risk_score": message_score,
        "url_risk_score": url_score,
        "risk_score": combined_score,
        "risk_level": get_risk_level(combined_score),
        "fusion_method": "MAXIMUM_SEVERITY_PRESERVATION",
    }


# ============================================================
# LEGACY CLASSIFICATION INTERFACE
# ============================================================

def classify_risk(message: str) -> Dict[str, Any]:
    """
    Legacy classification function.

    Delegates to the unified engine instead of maintaining
    duplicate detection rules.
    """

    return analyze_message(message)


# ============================================================
# HEALTH CHECK
# ============================================================

def get_detector_info() -> Dict[str, Any]:
    return {
        "name": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "status": "READY",
        "architecture": "COMPATIBILITY_LAYER",
        "primary_engine": (
            "app.services.message_detection.engine"
        ),
        "independent_detection_rules": False,
        "capabilities": [
            "unified_message_analysis",
            "embedded_url_analysis",
            "context_intelligence",
            "taxonomy_detection",
            "risk_fusion",
            "legacy_response_compatibility",
        ],
    }