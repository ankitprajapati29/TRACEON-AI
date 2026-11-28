# ============================================================
# SAFETRACE AI - ADVANCED URL SECURITY ANALYZER
# Integrated Modules | Normalized Findings | Risk Engine
# ============================================================

import importlib
import json
import re
import ssl
import urllib.request

from datetime import datetime, timezone
from typing import Any, Dict
from urllib.parse import urlparse, urlunparse
from concurrent.futures import ThreadPoolExecutor, as_completed


TRACEON_SECURITY_VERSION = "4.0"


# ============================================================
# MODULE LOADER
# ============================================================

def _traceon_load_module(module_name: str):
    candidates = [
        f"security.url_analyzer.{module_name}",
        f"url_analyzer.{module_name}",
        module_name,
    ]

    if __package__:
        candidates.insert(0, f"{__package__}.{module_name}")

    last_error = None

    for candidate in dict.fromkeys(candidates):
        try:
            return importlib.import_module(candidate)
        except ImportError as exc:
            last_error = exc

    raise ImportError(
        f"Cannot import {module_name}: {last_error}"
    )


# ============================================================
# SAFE MODULE EXECUTION
# ============================================================

def _traceon_run_module(
    module_name: str,
    function_name: str,
    url: str
):
    try:
        module = _traceon_load_module(module_name)
        function = getattr(module, function_name)
        result = function(url)

        if not isinstance(result, dict):
            result = {"result": result}

        return {
            "success": True,
            "data": result,
            "error": None,
        }

    except Exception as exc:
        return {
            "success": False,
            "data": None,
            "error": str(exc),
        }


def _traceon_run_candidates(
    module_name: str,
    function_candidates: list,
    url: str,
    extra_kwargs: dict = None,
):
    try:
        module = _traceon_load_module(module_name)

        function = None
        function_name = None

        for candidate_name in function_candidates:
            candidate = getattr(module, candidate_name, None)

            if callable(candidate):
                function = candidate
                function_name = candidate_name
                break

        if function is None:
            return {
                "success": False,
                "data": None,
                "error": (
                    "Analyzer function not found. "
                    f"Candidates: {function_candidates}"
                ),
            }

        result = function(url, **(extra_kwargs or {}))

        if not isinstance(result, dict):
            result = {"result": result}

        return {
            "success": True,
            "data": result,
            "error": None,
            "function_used": function_name,
        }

    except Exception as exc:
        return {
            "success": False,
            "data": None,
            "error": str(exc),
        }


# ============================================================
# PHASE 3.1 - URL STRUCTURE
# ============================================================

def _traceon_phase3_1(url: str):
    return _traceon_run_module(
        "url_structure_analyzer",
        "analyze_url_structure",
        url,
    )


# ============================================================
# PHASE 3.2 - ATTACK PATTERN DETECTION
# ============================================================

def _traceon_phase3_2(url: str):
    return _traceon_run_module(
        "url_attack_detector",
        "analyze_url_attack_patterns",
        url,
    )


# ============================================================
# PHASE 3.3 - ADVANCED URL ANALYSIS
# ============================================================

def _traceon_phase3_3(url: str):
    return _traceon_run_module(
        "advanced_url_analyzer",
        "analyze_advanced_url",
        url,
    )


# ============================================================
# PHASE 3.4 - INFRASTRUCTURE INTELLIGENCE
# DNS LOOKUP DISABLED
# ============================================================

def _traceon_phase3_4(url: str):
    try:
        module = _traceon_load_module(
            "infrastructure_intelligence"
        )

        function = getattr(
            module,
            "analyze_infrastructure"
        )

        result = function(
            url,
            dns_lookup=False
        )

        if not isinstance(result, dict):
            result = {"result": result}

        return {
            "success": True,
            "data": result,
            "error": None,
        }

    except Exception as exc:
        return {
            "success": False,
            "data": None,
            "error": str(exc),
        }


# ============================================================
# PHASE 3.5 - REPUTATION INTELLIGENCE
# ============================================================

def _traceon_phase3_5(url: str):
    return _traceon_run_module(
        "reputation_intelligence",
        "analyze_url_reputation",
        url,
    )


# ============================================================
# PHASE 2 - BRAND IMPERSONATION
# ============================================================

def _traceon_phase2(url: str):
    return _traceon_run_candidates(
        "brand_registry",
        [
            "analyze_brand_impersonation",
            "detect_brand_impersonation",
            "check_brand_impersonation",
            "analyze_brand",
            "analyze_url_brand",
            "analyze",
        ],
        url,
    )


# ============================================================
# WEB INSPECTOR
# ============================================================

def _traceon_web_inspection(url: str):
    return _traceon_run_candidates(
        "web_inspector",
        [
            "inspect_website",
            "inspect_url",
            "analyze_website",
            "analyze_url",
            "inspect",
            "run_inspection",
        ],
        url,
    )


# ============================================================
# FINDING NORMALIZATION
# ============================================================

_FINDING_KEYS = (
    "findings",
    "indicators",
    "evidence",
    "issues",
    "alerts",
    "detections",
    "warnings",
    "correlated_findings",
    "threat_patterns",
)


_SUSPICIOUS_BOOLEAN_KEYS = (
    "is_suspicious",
    "suspicious",
    "is_malicious",
    "malicious",
    "is_phishing",
    "phishing_detected",
    "is_risky",
    "risk_detected",
    "attack_detected",
    "impersonation_suspected",
)


def _traceon_extract_findings(data, module_name=""):
    """
    Normalize module output to a common finding format.
    Supports strings, dictionaries, lists and nested indicators.
    """

    findings = []

    if not isinstance(data, dict):
        return findings

    for key in _FINDING_KEYS:
        value = data.get(key)

        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    finding = dict(item)
                    finding.setdefault("source", module_name)
                    finding.setdefault("category", key)
                    findings.append(finding)

                elif isinstance(item, str) and item.strip():
                    findings.append({
                        "source": module_name,
                        "category": key,
                        "description": item.strip(),
                    })

        elif isinstance(value, dict):
            for nested_key, nested_value in value.items():
                if isinstance(nested_value, dict):
                    finding = dict(nested_value)
                    finding.setdefault("source", module_name)
                    finding.setdefault("category", key)
                    finding.setdefault("name", nested_key)
                    findings.append(finding)

                elif isinstance(nested_value, str) and nested_value.strip():
                    findings.append({
                        "source": module_name,
                        "category": key,
                        "name": nested_key,
                        "description": nested_value.strip(),
                    })

        elif isinstance(value, str) and value.strip():
            findings.append({
                "source": module_name,
                "category": key,
                "description": value.strip(),
            })

    # Boolean signals
    for key in _SUSPICIOUS_BOOLEAN_KEYS:
        if data.get(key) is True:
            findings.append({
                "source": module_name,
                "indicator": key,
                "description": key.replace("_", " ").title(),
                "severity": (
                    "CRITICAL"
                    if key in (
                        "is_malicious",
                        "malicious",
                        "is_phishing",
                        "phishing_detected",
                    )
                    else "HIGH"
                ),
            })

    # Nested detection structures
    for container_key in (
        "security_analysis",
        "analysis",
        "result",
        "details",
    ):
        nested = data.get(container_key)

        if isinstance(nested, dict) and nested is not data:
            findings.extend(
                _traceon_extract_findings(
                    nested,
                    module_name
                )
            )

    return findings


# ============================================================
# RISK NORMALIZATION
# ============================================================

def _traceon_normalize_risk(value):
    if value is None:
        return None

    value = str(value).upper().strip()

    mapping = {
        "CRITICAL": "CRITICAL",
        "VERY HIGH": "CRITICAL",
        "SEVERE": "CRITICAL",

        "HIGH": "HIGH",
        "DANGEROUS": "HIGH",

        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",

        "LOW": "LOW",

        "SAFE": "SAFE",
        "NONE": "SAFE",
        "BENIGN": "SAFE",
    }

    return mapping.get(value)


# ============================================================
# RISK AGGREGATION ENGINE
# ============================================================

def _traceon_calculate_risk(module_results):

    severity_weights = {
        "CRITICAL": 90,
        "VERY HIGH": 90,
        "SEVERE": 90,

        "HIGH": 65,
        "DANGEROUS": 65,

        "MEDIUM": 40,
        "MODERATE": 40,

        "LOW": 15,
        "INFO": 0,
        "INFORMATIONAL": 0,
    }

    verdict_scores = {
        "SAFE": 0,
        "LOW": 15,
        "MEDIUM": 40,
        "HIGH": 75,
        "CRITICAL": 95,
    }

    priority = {
        "SAFE": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
    }

    suspicious_patterns = (
        "suspicious",
        "phishing",
        "credential harvesting",
        "malicious",
        "malware",
        "exploit",
        "typosquatting",
        "brand impersonation",
        "url obfuscation",
        "obfuscated url",
        "shortened url",
        "suspicious tld",
        "suspicious domain",
        "ip address url",
        "excessive subdomain",
        "punycode",
        "homograph",
        "fake login",
        "fake website",
        "spoofing",
        "javascript url",
        "encoded payload",
        "dangerous scheme",
        "untrusted destination",
        "credential collection",
        "redirect abuse",
        "suspicious redirect",
        "high hostname entropy",
        "hostname entropy",
        "impersonation",
        "attack pattern",
        "command injection",
        "path traversal",
        "directory traversal",
        "open redirect",
        "data exfiltration",
        "dynamic execution",
        "credential harvesting",
        "otp theft",
        "password theft",
        "fake payment gateway",
        "malicious redirect chain",
        "redirect chain",
        "javascript injection",
        "script injection",
        "iframe injection",
        "drive by download",
        "malicious file download",
        "phishing kit",
        "fake browser update",
        "clipboard hijacking",
        "service worker abuse",
        "suspicious form submission",
        "suspicious external script",
        "malware distribution",
        "known phishing domain",
        "known malicious domain",
        "top-level domain appears in a heuristic watchlist",
        "phishing related keywords",
        "domain contains keywords commonly used",
        "virustotal reported",
        "malicious engine detections",
        "suspicious engine detections",
        "domain matched a local threat-intelligence indicator",
        "known threat domain",
    )

    critical_patterns = (
        "confirmed phishing",
        "credential harvesting",
        "malware confirmed",
        "confirmed malicious",
        "active exploit",
        "malicious payload",
        "confirmed malware",
        "confirmed phishing",
        "credential harvesting",
        "malware confirmed",
        "confirmed malicious",
        "active exploit",
        "malicious payload",
        "confirmed malware",
        "confirmed credential theft",
        "confirmed malware delivery",
        "verified phishing kit",
        "confirmed malicious redirect",
        "url matched a local threat-intelligence indicator",
        "known threat url",
    )

    findings_map = {}
    module_scores = []
    module_risks = []
    suspicious_flags = set()

    modules_successful = 0
    modules_failed = 0

    suspicious_count = 0
    critical_detected = False

    for module_name, module_result in module_results.items():

        if (
            not isinstance(module_result, dict)
            or module_result.get("success") is not True
        ):
            modules_failed += 1
            continue

        modules_successful += 1

        data = module_result.get("data")

        if not isinstance(data, dict):
            continue

        # ----------------------------------------------------
        # Module direct score
        # ----------------------------------------------------

        for score_key in (
            "risk_score",
            "threat_score",
            "security_score",
        ):
            score = data.get(score_key)

            if (
                isinstance(score, (int, float))
                and not isinstance(score, bool)
                and 0 <= score <= 100
            ):
                module_scores.append(score)
                break

        # ----------------------------------------------------
        # Module verdict
        # ----------------------------------------------------

        for risk_key in (
            "risk_level",
            "threat_level",
            "severity",
            "classification",
        ):
            normalized = _traceon_normalize_risk(
                data.get(risk_key)
            )

            if normalized:
                module_risks.append(normalized)
                break

        # ----------------------------------------------------
        # Findings
        # ----------------------------------------------------

        seen_module_findings = set()

        for finding in _traceon_extract_findings(
            data,
            module_name
        ):

            if not isinstance(finding, dict):
                continue

            severity = str(
                finding.get("severity", "")
            ).upper().strip()

            indicator = str(
                finding.get("indicator")
                or finding.get("description")
                or finding.get("name")
                or finding.get("type")
                or finding.get("message")
                or ""
            ).lower().strip().replace("_", " ")

            if not indicator:
                continue

            dedup_key = (
                indicator,
                severity,
            )

            if dedup_key in seen_module_findings:
                continue

            seen_module_findings.add(dedup_key)

            text_is_suspicious = any(
                pattern in indicator
                for pattern in suspicious_patterns
            )

            explicit_suspicious_severity = severity in (
                "MEDIUM",
                "MODERATE",
                "HIGH",
                "DANGEROUS",
                "VERY HIGH",
                "SEVERE",
                "CRITICAL",
            )

            is_suspicious = (
                text_is_suspicious
                or explicit_suspicious_severity
            )

            if is_suspicious:

                suspicious_count += 1

                weight = severity_weights.get(
                    severity,
                    40
                )

                key = (
                    indicator,
                    severity or "UNSPECIFIED",
                )

                if key not in findings_map:
                    findings_map[key] = {
                        "weight": weight,
                        "sources": set(),
                    }

                findings_map[key]["sources"].add(
                    module_name
                )

            # Critical checks
            if (
                severity == "CRITICAL"
                or any(
                    pattern in indicator
                    for pattern in critical_patterns
                )
            ):
                critical_detected = True

        # ----------------------------------------------------
        # Boolean flags
        # ----------------------------------------------------

        for flag in _SUSPICIOUS_BOOLEAN_KEYS:

            if data.get(flag) is True:

                suspicious_flags.add(
                    (module_name, flag)
                )

                suspicious_count += 1

                if flag in (
                    "is_malicious",
                    "malicious",
                    "is_phishing",
                    "phishing_detected",
                ):
                    critical_detected = True

    # --------------------------------------------------------
    # Evidence scoring
    # --------------------------------------------------------

    weighted_values = []

    for finding in findings_map.values():

        weight = finding["weight"]
        source_count = len(finding["sources"])

        if weight > 0:
            multi_source_bonus = min(
                (source_count - 1) * 5,
                15
            )

            weighted_values.append(
                weight + multi_source_bonus
            )

    weighted_values.sort(reverse=True)

    total = weighted_values[0] if weighted_values else 0

    # Additional independent findings add diminishing weight
    for value in weighted_values[1:]:
        total += round(value * 0.40)

    # Boolean detection signals
    total += min(
        len(suspicious_flags) * 5,
        15
    )

    # Module-provided scores
    if module_scores:
        total = max(
            total,
            max(module_scores)
        )

    # Strongest module verdict
    strongest_risk = max(
        module_risks,
        key=lambda x: priority.get(x, 0),
        default=None
    )

    if strongest_risk:
        total = max(
            total,
            verdict_scores.get(strongest_risk, 0)
        )

    final_score = min(
        100,
        max(0, round(total))
    )

    # --------------------------------------------------------
    # Risk overrides
    # --------------------------------------------------------


    # Critical evidence = CRITICAL
    if critical_detected:
        final_score = max(
            final_score,
            95
        )

    # --------------------------------------------------------
    # Final verdict
    # --------------------------------------------------------

    if critical_detected or final_score >= 95:
        risk_level = "CRITICAL"

    elif strongest_risk == "HIGH" or final_score >= 60:
        risk_level = "HIGH"

    elif strongest_risk == "MEDIUM" or final_score >= 40:
        risk_level = "MEDIUM"

    elif final_score >= 15:
        risk_level = "LOW"

    else:
        risk_level = "LOW"

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "modules_successful": modules_successful,
        "modules_failed": modules_failed,
        "suspicious_indicators_count": suspicious_count,
        "critical_detected": critical_detected,
        "unique_findings_count": len(findings_map),
        "modules_total": len(module_results),
    }


# ============================================================
# INTELLIGENCE ENGINE
# ============================================================

def _traceon_run_intelligence_engine(
    module_results,
    target=None
):
    try:
        from security import intelligence_engine as module

        function = getattr(
            module,
            "analyze_intelligence",
            None
        )

        if not callable(function):
            function = getattr(
                module,
                "run_intelligence_engine",
                None
            )

        if not callable(function):
            return {
                "success": False,
                "data": None,
                "error": (
                    "Intelligence Engine entry point not found"
                ),
            }

        result = function(
            module_results,
            target=target
        )

        if not isinstance(result, dict):
            result = {"result": result}

        return {
            "success": True,
            "data": result,
            "error": None,
        }

    except Exception as exc:
        return {
            "success": False,
            "data": None,
            "error": str(exc),
        }


# ============================================================
# SECURITY ANALYSIS ORCHESTRATOR
# ============================================================


def _traceon_security_analysis(url: str):

    phase_functions = {
        "phase_2_brand_impersonation": _traceon_phase2,
        "phase_3_1_url_structure": _traceon_phase3_1,
        "phase_3_2_attack_patterns": _traceon_phase3_2,
        "phase_3_3_advanced_analysis": _traceon_phase3_3,
        "phase_3_4_infrastructure": _traceon_phase3_4,
        "phase_3_5_reputation": _traceon_phase3_5,
        "phase_3_6_web_inspection": _traceon_web_inspection,
    }

    module_results = {}

    # Execute all seven security modules concurrently.
    with ThreadPoolExecutor(max_workers=7) as executor:

        futures = {
            executor.submit(function, url): name
            for name, function in phase_functions.items()
        }

        for future in as_completed(futures):
            module_name = futures[future]

            try:
                module_results[module_name] = future.result()

            except Exception as exc:
                module_results[module_name] = {
                    "success": False,
                    "data": None,
                    "error": str(exc),
                }

    # Collect module findings.
    all_findings = []

    for module_name, module_result in module_results.items():

        if (
            isinstance(module_result, dict)
            and module_result.get("success") is True
        ):
            data = module_result.get("data")

            if isinstance(data, dict):
                all_findings.extend(
                    _traceon_extract_findings(data, module_name)
                )

    # Run intelligence engine after all module results are available.
    intelligence_result = _traceon_run_intelligence_engine(
        module_results,
        target=url
    )

    module_results["intelligence_engine"] = intelligence_result

    if intelligence_result.get("success") is True:
        intelligence_data = intelligence_result.get("data")

        if isinstance(intelligence_data, dict):
            all_findings.extend(
                _traceon_extract_findings(
                    intelligence_data,
                    "intelligence_engine"
                )
            )

    # Aggregate risk.
    risk = _traceon_calculate_risk(module_results)

    successful_modules = [
        name
        for name, result in module_results.items()
        if isinstance(result, dict)
        and result.get("success") is True
    ]

    failed_modules = [
        name
        for name, result in module_results.items()
        if not isinstance(result, dict)
        or result.get("success") is not True
    ]

    return {
        "security_version": TRACEON_SECURITY_VERSION,
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "findings": all_findings,
        "module_results": module_results,
        "modules_successful": len(successful_modules),
        "modules_failed": len(failed_modules),
        "successful_module_names": successful_modules,
        "failed_module_names": failed_modules,
        "intelligence_analysis": intelligence_result,
        "risk_diagnostics": risk,
    }



# ============================================================
# DOMAIN AGE - RDAP
# ============================================================

def _traceon_get_domain_age(url: str) -> dict:

    unavailable = {
        "status": "unavailable",
        "registered_on": None,
        "age_days": None,
        "age_text": None,
    }

    try:

        hostname = urlparse(
            url if "://" in url
            else f"https://{url}"
        ).hostname

        if not hostname:
            return unavailable.copy()

        hostname = hostname.lower().strip(".")
        labels = hostname.split(".")

        candidates = [
            ".".join(labels[i:])
            for i in range(len(labels) - 1)
        ]

        registered_on = None
        queried_domain = None

        for candidate in candidates:

            request = urllib.request.Request(
                f"https://rdap.org/domain/{candidate}",
                headers={
                    "User-Agent": "SAFETRACE-AI/4.0"
                },
            )

            try:

                context = ssl.create_default_context()

                try:
                    import certifi
                    context.load_verify_locations(
                        certifi.where()
                    )
                except ImportError:
                    pass

                with urllib.request.urlopen(
                    request,
                    timeout=6,
                    context=context,
                ) as response:

                    data = json.loads(
                        response.read().decode("utf-8")
                    )

                for event in data.get("events", []):

                    if (
                        str(event.get("eventAction", "")).lower()
                        == "registration"
                    ):

                        registered_on = event.get(
                            "eventDate"
                        )

                        queried_domain = candidate
                        break

                if registered_on:
                    break

            except Exception:
                continue

        if not registered_on:
            return unavailable.copy()

        registration_date = datetime.fromisoformat(
            registered_on.replace("Z", "+00:00")
        ).date()

        today = datetime.now(
            timezone.utc
        ).date()

        age_days = (
            today - registration_date
        ).days

        if age_days < 0:
            return unavailable.copy()

        years = age_days // 365
        months = (age_days % 365) // 30

        if years:
            age_text = (
                f"{years} years, {months} months"
            )

        elif months:
            age_text = f"{months} months"

        else:
            age_text = f"{age_days} days"

        return {
            "status": "available",
            "domain": queried_domain,
            "registered_on": registration_date.isoformat(),
            "age_days": age_days,
            "age_text": age_text,
        }

    except Exception:
        return unavailable.copy()


# ============================================================
# URL EXTRACTION
# ============================================================

_URL_PATTERN = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'(){}]+"
)


# ============================================================
# URL CLEANING
# ============================================================

def _traceon_clean_url_candidate(candidate: str) -> str:

    candidate = (candidate or "").strip()

    return candidate.rstrip(
        ".,!?;:)]}\\\"'`>"
    )


# ============================================================
# URL NORMALIZATION
# ============================================================

def _traceon_normalize_url(url: str) -> str:

    url = _traceon_clean_url_candidate(url)

    if not url:
        return ""

    if url.lower().startswith("www."):
        url = "https://" + url

    parsed = urlparse(url)

    if not parsed.scheme:
        url = "https://" + url
        parsed = urlparse(url)

    host = (parsed.hostname or "").lower()

    if not host:
        return url

    try:
        port = parsed.port
    except ValueError:
        return url

    netloc = host

    # Preserve userinfo for detection
    if parsed.username or parsed.password:

        credentials = parsed.username or ""

        if parsed.password:
            credentials += ":" + parsed.password

        netloc = credentials + "@" + netloc

    # Preserve non-default ports
    if port and not (
        (
            parsed.scheme.lower() == "http"
            and port == 80
        )
        or (
            parsed.scheme.lower() == "https"
            and port == 443
        )
    ):
        netloc += f":{port}"

    return urlunparse((
        parsed.scheme.lower() or "https",
        netloc,
        parsed.path or "/",
        parsed.params,
        parsed.query,
        parsed.fragment,
    ))


# ============================================================
# URL VALIDATION
# ============================================================

def _traceon_url_validation(url: str) -> dict:

    normalized = _traceon_normalize_url(url)
    parsed = urlparse(normalized)

    errors = []

    if parsed.scheme.lower() not in (
        "http",
        "https",
    ):
        errors.append("Unsupported URL scheme")

    if not parsed.hostname:
        errors.append("Missing hostname")

    try:
        if parsed.port is not None and not (
            1 <= parsed.port <= 65535
        ):
            errors.append("Invalid port")

    except ValueError:
        errors.append("Invalid port")

    return {
        "is_valid": not errors,
        "errors": errors,
        "scheme": parsed.scheme.lower(),
        "hostname": (
            parsed.hostname or ""
        ).lower(),
        "domain": (
            parsed.hostname or ""
        ).lower(),
        "path": parsed.path or "/",
        "query": parsed.query,
        "fragment": parsed.fragment,
    }


# ============================================================
# PHASE 1 - SINGLE URL
# ============================================================

def _traceon_phase1_analyze_single_url(
    url: str
) -> dict:

    original = (url or "").strip()

    normalized = _traceon_normalize_url(
        original
    )

    validation = _traceon_url_validation(
        normalized
    )

    if (
        not original
        or not validation["is_valid"]
    ):

        return {
            "success": False,
            "url": original,
            "original_url": original,
            "normalized_url": normalized,
            "is_valid": False,
            "validation_errors": validation["errors"],
            "message": "Invalid URL",
        }

    return {
        "success": True,
        "url": normalized,
        "original_url": original,
        "normalized_url": normalized,
        "is_valid": True,
        "scheme": validation["scheme"],
        "hostname": validation["hostname"],
        "domain": validation["domain"],
        "path": validation["path"],
        "query": validation["query"],
        "fragment": validation["fragment"],
        "validation_errors": [],
    }


# ============================================================
# PHASE 1 - MESSAGE URL EXTRACTION
# ============================================================

def _traceon_phase1_analyze_urls(
    text: str
) -> dict:

    message = text or ""

    found = []
    seen = set()

    for match in _URL_PATTERN.findall(message):

        original = _traceon_clean_url_candidate(
            match
        )

        normalized = _traceon_normalize_url(
            original
        )

        if not normalized or normalized in seen:
            continue

        seen.add(normalized)

        validation = _traceon_url_validation(
            normalized
        )

        found.append({
            "url": normalized,
            "original_url": original,
            "normalized_url": normalized,
            "is_valid": validation["is_valid"],
            "validation_errors": validation["errors"],
            "scheme": validation["scheme"],
            "hostname": validation["hostname"],
            "domain": validation["domain"],
            "path": validation["path"],
            "query": validation["query"],
            "fragment": validation["fragment"],
        })

    return {
        "success": True,
        "urls": found,
        "total_urls": len(found),
        "urls_found": len(found),
        "message": message,
    }


# ============================================================
# PUBLIC PHASE 1 FUNCTIONS
# ============================================================

def analyze_single_url_phase1(
    url: str
) -> dict:

    return _traceon_phase1_analyze_single_url(
        url
    )


def analyze_urls_phase1(
    text: str
) -> dict:

    return _traceon_phase1_analyze_urls(
        text
    )

# ============================================================
# TRACEON AI + VIRUSTOTAL COMBINED RISK ENGINE
# ============================================================

def _traceon_combine_risk_scores(
    traceon_score: int,
    virustotal_statistics: dict | None = None,
) -> dict:

    # Validate TRACEON score
    traceon_score = max(0, min(100, int(traceon_score)))

    # VirusTotal unavailable
    if not isinstance(virustotal_statistics, dict):
        return {
            "original_traceon_score": traceon_score,
            "virustotal_score": None,
            "combined_risk_score": traceon_score,
            "risk_level": (
                "CRITICAL" if traceon_score >= 95
                else "HIGH" if traceon_score >= 60
                else "MEDIUM" if traceon_score >= 40
                else "LOW"
            ),
            "virustotal_available": False,
            "message": "VirusTotal intelligence unavailable.",
        }

    malicious = max(
        0, int(virustotal_statistics.get("malicious", 0))
    )

    suspicious = max(
        0, int(virustotal_statistics.get("suspicious", 0))
    )

    harmless = max(
        0, int(virustotal_statistics.get("harmless", 0))
    )

    undetected = max(
        0, int(virustotal_statistics.get("undetected", 0))
    )

    total_engines = malicious + suspicious + harmless + undetected

    if total_engines == 0:
        return {
            "original_traceon_score": traceon_score,
            "virustotal_score": None,
            "combined_risk_score": traceon_score,
            "risk_level": (
                "CRITICAL" if traceon_score >= 95
                else "HIGH" if traceon_score >= 60
                else "MEDIUM" if traceon_score >= 45
                else "LOW"
            ),
            "virustotal_available": False,
            "message": "No usable VirusTotal engine statistics.",
        }

    # Detection ratio
    detection_ratio = (
        malicious + suspicious
    ) / total_engines

    # Evidence-weighted VirusTotal contribution
    malicious_points = min(malicious * 30, 90)
    suspicious_points = min(suspicious * 22, 66)
    ratio_points = round(detection_ratio * 20)

    vt_score = min(
        100,
        malicious_points + suspicious_points + ratio_points
    )

    # Combine both assessments without hiding strong VT evidence
    weighted_score = round(
        (traceon_score * 0.65) + (vt_score * 0.35)
    )

    combined_score = max(
        weighted_score,
        vt_score
    )

    combined_score = min(100, max(0, combined_score))

    if combined_score >= 95:
        risk_level = "CRITICAL"
    elif combined_score >= 60:
        risk_level = "HIGH"
    elif combined_score >= 40:
        risk_level = "MEDIUM"
    elif combined_score >= 15:
        risk_level = "LOW"
    else:
        risk_level = "LOW"

    return {
        "original_traceon_score": traceon_score,
        "virustotal_score": vt_score,
        "combined_risk_score": combined_score,
        "risk_level": risk_level,
        "virustotal_available": True,
        "virustotal_statistics": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
        },
        "message": "Combined security assessment completed.",
    }

# ============================================================
# INTEGRATED SINGLE URL ANALYZER
# ============================================================

def analyze_single_url(
    url: str
) -> Dict[str, Any]:

    base_result = (
        _traceon_phase1_analyze_single_url(
            url
        )
    )

    if not isinstance(base_result, dict):
        return base_result

    if base_result.get("success") is False:
        return base_result

    security_url = (
        base_result.get("normalized_url")
        or base_result.get("url")
        or url
    )

    security_result = (
        _traceon_security_analysis(
            security_url
        )
    )

    base_result["security_analysis"] = (
        security_result
    )

    base_result["domain_age"] = (
        _traceon_get_domain_age(
            security_url
        )
    )

    base_result["risk_score"] = (
        security_result["risk_score"]
    )

    base_result["risk_level"] = (
        security_result["risk_level"]
    )

    base_result["security_findings"] = (
        security_result["findings"]
    )

    base_result["security_modules_successful"] = (
        security_result["modules_successful"]
    )

    base_result["security_modules_failed"] = (
        security_result["modules_failed"]
    )

    return base_result


# ============================================================
# INTEGRATED MESSAGE URL ANALYZER
# ============================================================

def analyze_urls(
    text: str
) -> Dict[str, Any]:

    base_result = (
        _traceon_phase1_analyze_urls(
            text
        )
    )

    if not isinstance(base_result, dict):
        return base_result

    urls_data = base_result.get(
        "urls",
        []
    )

    if not isinstance(urls_data, list):
        urls_data = []

    analyzed_urls = []

    for url_data in urls_data:

        if not isinstance(url_data, dict):
            analyzed_urls.append(url_data)
            continue

        original_url = (
            url_data.get("original_url")
            or url_data.get("url")
            or url_data.get("normalized_url")
        )

        normalized_url = (
            url_data.get("normalized_url")
            or original_url
        )

        if not normalized_url:
            analyzed_urls.append(url_data)
            continue

        if not url_data.get("is_valid", True):
            analyzed_urls.append(url_data)
            continue

        security_result = (
            _traceon_security_analysis(
                normalized_url
            )
        )

        url_data["security_analysis"] = (
            security_result
        )

        url_data["domain_age"] = (
            _traceon_get_domain_age(
                normalized_url
            )
        )

        url_data["risk_score"] = (
            security_result["risk_score"]
        )

        url_data["risk_level"] = (
            security_result["risk_level"]
        )

        url_data["security_findings"] = (
            security_result["findings"]
        )

        url_data["security_modules_successful"] = (
            security_result["modules_successful"]
        )

        url_data["security_modules_failed"] = (
            security_result["modules_failed"]
        )

        analyzed_urls.append(url_data)

    base_result["urls"] = analyzed_urls

    base_result["security_version"] = (
        TRACEON_SECURITY_VERSION
    )

    base_result["security_analysis_enabled"] = True

    # --------------------------------------------------------
    # Overall risk score
    # --------------------------------------------------------

    all_scores = [
        u.get("risk_score", 0)
        for u in analyzed_urls
        if isinstance(u, dict)
        and isinstance(
            u.get("risk_score", 0),
            (int, float)
        )
        and not isinstance(
            u.get("risk_score", 0),
            bool
        )
    ]

    base_result["overall_risk_score"] = (
        max(all_scores, default=0)
    )

    score = base_result["overall_risk_score"]

    if score >= 95:
        overall_level = "CRITICAL"

    elif score >= 75:
        overall_level = "HIGH"

    elif score >= 40:
        overall_level = "MEDIUM"

    else:
        overall_level = "LOW"

    base_result["overall_risk_level"] = (
        overall_level
    )

    # --------------------------------------------------------
    # Total findings
    # --------------------------------------------------------

    base_result["total_security_findings"] = (
        sum(
            len(
                u.get(
                    "security_findings",
                    []
                )
            )
            for u in analyzed_urls
            if isinstance(u, dict)
        )
    )

    return base_result


# ============================================================
# END SAFETRACE URL ANALYZER
# ============================================================