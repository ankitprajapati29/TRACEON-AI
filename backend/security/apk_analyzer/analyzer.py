"""
TRACEON AI - ADVANCED APK ANALYZER
Static analysis only. APK files are never installed or executed.

Features:
- APK file and ZIP validation with resource limits
- SHA-256 fingerprint
- Android package metadata and component extraction
- Permission classification and risk indicators
- DEX string/API-reference heuristics
- URL extraction from DEX strings
- Evidence-based risk scoring
- Structured JSON-safe output

Requires:
    androguard==4.1.4
"""

from __future__ import annotations

import hashlib
import logging
import re
import zipfile

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from androguard.core.apk import APK


logger = logging.getLogger(__name__)


# ============================================================
# CONFIGURATION
# ============================================================

MAX_APK_SIZE = 200 * 1024 * 1024
MAX_ZIP_ENTRIES = 20000
MAX_UNCOMPRESSED_SIZE = 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200

MAX_DEX_FILES = 20
MAX_DEX_SCAN_BYTES = 64 * 1024 * 1024

MAX_FINDINGS = 100
MAX_URLS = 50

APK_REQUIRED_FILES = {
    "AndroidManifest.xml"
}

SUPPORTED_EXTENSION = ".apk"


# ============================================================
# PERMISSION RISK DATABASE
# ============================================================

# Permission presence is not proof of malicious activity.

PERMISSION_RISK = {

    "android.permission.READ_SMS": (
        "HIGH", 15, "Can read SMS messages."
    ),

    "android.permission.RECEIVE_SMS": (
        "HIGH", 12, "Can receive SMS messages."
    ),

    "android.permission.SEND_SMS": (
        "HIGH", 18, "Can send SMS messages."
    ),

    "android.permission.READ_CALL_LOG": (
        "HIGH", 15, "Can read call history."
    ),

    "android.permission.WRITE_CALL_LOG": (
        "HIGH", 15, "Can modify call history."
    ),

    "android.permission.RECORD_AUDIO": (
        "MEDIUM", 8, "Can record audio."
    ),

    "android.permission.CAMERA": (
        "MEDIUM", 6, "Can access the camera."
    ),

    "android.permission.READ_CONTACTS": (
        "MEDIUM", 8, "Can read contacts."
    ),

    "android.permission.WRITE_CONTACTS": (
        "MEDIUM", 7, "Can modify contacts."
    ),

    "android.permission.READ_PHONE_STATE": (
        "MEDIUM", 7, "Can access phone state or identifiers."
    ),

    "android.permission.CALL_PHONE": (
        "MEDIUM", 8, "Can initiate phone calls."
    ),

    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "MEDIUM", 7, "Can request installation of other packages; may be legitimate for app installers or updaters."
    ),

    "android.permission.QUERY_ALL_PACKAGES": (
        "LOW", 3, "Can enumerate installed packages."
    ),

    "android.permission.SYSTEM_ALERT_WINDOW": (
        "HIGH", 12, "Can draw overlays over other applications."
    ),

    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "HIGH", 15, "Accessibility service capability."
    ),

    "android.permission.RECEIVE_BOOT_COMPLETED": (
        "LOW", 3, "Can start work after device boot."
    ),

    "android.permission.READ_EXTERNAL_STORAGE": (
        "LOW", 3, "Can read shared external storage on older Android versions."
    ),

    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "MEDIUM", 8, "Broad shared-storage access."
    ),

    "android.permission.ACCESS_FINE_LOCATION": (
        "MEDIUM", 7, "Can access precise location."
    ),

    "android.permission.ACCESS_COARSE_LOCATION": (
        "LOW", 4, "Can access approximate location."
    ),

    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "HIGH", 10, "Can access location in the background."
    ),

    "android.permission.INTERNET": (
        "INFO", 0, "Can access the network."
    ),

    "android.permission.ACCESS_NETWORK_STATE": (
        "INFO", 0, "Can inspect network connectivity."
    ),
}


# ============================================================
# DEX STATIC INDICATORS
# ============================================================

DEX_INDICATORS = [

    {
        "id": "runtime_command_execution",
        "patterns": [
            r"Ljava/lang/Runtime;",
            r"Ljava/lang/ProcessBuilder;"
        ],
        "severity": "LOW",
        "score": 3,
        "description": "References process-execution APIs; actual execution is not confirmed."
    },

    {
        "id": "dynamic_code_loading",
        "patterns": [
            r"DexClassLoader",
            r"InMemoryDexClassLoader"
        ],
        "severity": "MEDIUM",
        "score": 6,
        "description": "References APIs capable of loading DEX code dynamically; usage may be legitimate."
    },

    {
        "id": "reflection",
        "patterns": [
            r"Ljava/lang/reflect/",
            r"java/lang/Class;->forName"
        ],
        "severity": "LOW",
        "score": 3,
        "description": "Uses Java reflection."
    },

    {
        "id": "accessibility_capability",
        "patterns": [
            r"AccessibilityService",
            r"performGlobalAction"
        ],
        "severity": "MEDIUM",
        "score": 8,
        "description": "References Android accessibility capabilities."
    },

    {
        "id": "sms_api_reference",
        "patterns": [
            r"SmsManager",
            r"sendTextMessage"
        ],
        "severity": "HIGH",
        "score": 12,
        "description": "References APIs associated with sending SMS."
    },

    {
        "id": "device_admin_reference",
        "patterns": [
            r"DeviceAdminReceiver",
            r"DevicePolicyManager"
        ],
        "severity": "MEDIUM",
        "score": 7,
        "description": "References device-administration capabilities."
    },

    {
        "id": "crypto_or_payload_obfuscation",
        "patterns": [
            r"javax/crypto/",
            r"Cipher;->",
            r"Base64;->decode"
        ],
        "severity": "LOW",
        "score": 3,
        "description": "References cryptography or decoding APIs."
    },

    {
        "id": "native_library_loading",
        "patterns": [
            r"System;->loadLibrary",
            r"Runtime;->load"
        ],
        "severity": "LOW",
        "score": 4,
        "description": "References native library loading."
    },

]


# ============================================================
# URL EXTRACTION
# ============================================================

URL_PATTERN = re.compile(
    rb"""https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,2048}""",
    re.IGNORECASE
)

SUSPICIOUS_URL_TERMS = (
    "pastebin.com",
    "raw.githubusercontent.com",
    "ngrok",
    "duckdns",
    "no-ip",
    "serveo.net",
    "trycloudflare.com",
)


# ============================================================
# CUSTOM EXCEPTION
# ============================================================

class APKAnalysisError(Exception):
    """Raised when APK validation or analysis fails."""


# ============================================================
# JSON SAFE CONVERSION
# ============================================================

def _json_safe(value: Any) -> Any:

    if value is None:
        return None

    if isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, (list, tuple, set)):
        return [
            _json_safe(item)
            for item in value
        ]

    if isinstance(value, dict):
        return {
            str(key): _json_safe(val)
            for key, val in value.items()
        }

    return str(value)


# ============================================================
# SAFE ANDROGUARD METHOD CALL
# ============================================================

def _safe_call(
    apk: APK,
    method_name: str,
    default: Any = None
) -> Any:

    try:

        method = getattr(apk, method_name, None)

        if not callable(method):
            return default

        value = method()

        if value is None:
            return default

        return _json_safe(value)

    except Exception as exc:

        logger.warning(
            "Unable to extract %s: %s",
            method_name,
            exc
        )

        return default


# ============================================================
# FILE INFORMATION
# ============================================================

def _get_file_info(
    file_path: str | Path
) -> dict[str, Any]:

    path = Path(file_path)

    if not path.exists():
        raise APKAnalysisError("APK file does not exist.")

    if not path.is_file():
        raise APKAnalysisError("Provided path is not a file.")

    if path.suffix.lower() != SUPPORTED_EXTENSION:
        raise APKAnalysisError("Only .apk files are supported.")

    size = path.stat().st_size

    if size <= 0:
        raise APKAnalysisError("APK file is empty.")

    if size > MAX_APK_SIZE:

        raise APKAnalysisError(
            "APK exceeds maximum allowed size of 200 MB."
        )

    return {
        "filename": path.name,
        "file_size_bytes": size,
        "file_size_mb": round(
            size / (1024 * 1024), 3
        ),
        "extension": path.suffix.lower()
    }


# ============================================================
# SHA-256 HASHING
# ============================================================

def _calculate_sha256(
    file_path: str | Path
) -> str:

    digest = hashlib.sha256()

    with open(file_path, "rb") as source:

        for chunk in iter(
            lambda: source.read(1024 * 1024),
            b""
        ):

            digest.update(chunk)

    return digest.hexdigest()


# ============================================================
# APK ZIP STRUCTURE VALIDATION
# ============================================================

def _validate_apk_structure(
    file_path: str | Path
) -> dict[str, Any]:

    path = Path(file_path)

    try:

        with path.open("rb") as source:
            signature = source.read(4)

        if signature[:2] != b"PK":
            raise APKAnalysisError(
                "File is not a valid ZIP-based APK."
            )

        if not zipfile.is_zipfile(path):
            raise APKAnalysisError(
                "APK is not a valid ZIP archive."
            )

        with zipfile.ZipFile(path, "r") as archive:

            entries = archive.infolist()

            if not entries:
                raise APKAnalysisError(
                    "APK archive contains no files."
                )

            if len(entries) > MAX_ZIP_ENTRIES:
                raise APKAnalysisError(
                    "APK contains too many archive entries."
                )

            names = [
                entry.filename
                for entry in entries
            ]

            if len(names) != len(set(names)):
                raise APKAnalysisError(
                    "APK contains duplicate archive entries."
                )

            if APK_REQUIRED_FILES - set(names):
                raise APKAnalysisError(
                    "AndroidManifest.xml is missing from APK."
                )

            total_compressed = sum(
                entry.compress_size
                for entry in entries
            )

            total_uncompressed = sum(
                entry.file_size
                for entry in entries
            )

            if total_uncompressed > MAX_UNCOMPRESSED_SIZE:
                raise APKAnalysisError(
                    "APK exceeds maximum uncompressed size."
                )

            if total_compressed == 0 and total_uncompressed:
                raise APKAnalysisError(
                    "APK has an invalid compression structure."
                )

            ratio = (
                total_uncompressed / total_compressed
                if total_compressed
                else 0
            )

            if ratio > MAX_COMPRESSION_RATIO:
                raise APKAnalysisError(
                    "APK has a suspicious compression ratio."
                )

            corrupted = archive.testzip()

            if corrupted:
                raise APKAnalysisError(
                    f"Corrupted APK archive entry: {corrupted}"
                )

            dex_files = [
                name
                for name in names
                if re.fullmatch(
                    r"classes(?:\d+)?\.dex",
                    Path(name).name
                )
            ]

            resource_count = sum(
                name.startswith("res/")
                for name in names
            )

            native_libs = [
                name
                for name in names
                if name.startswith("lib/")
                and name.endswith(".so")
            ]

            return {

                "is_valid_zip": True,

                "manifest_present": True,

                "dex_present": bool(dex_files),

                "dex_file_count": len(dex_files),

                "dex_files": dex_files,

                "resource_file_count": resource_count,

                "native_library_count": len(native_libs),

                "native_libraries": native_libs[:100],

                "archive_entry_count": len(entries),

                "compressed_size_bytes": total_compressed,

                "uncompressed_size_bytes": total_uncompressed,

                "compression_ratio": round(ratio, 2),

                "integrity_check": "passed"

            }

    except zipfile.BadZipFile as exc:

        raise APKAnalysisError(
            "APK archive is corrupted or invalid."
        ) from exc

    except OSError as exc:

        raise APKAnalysisError(
            f"Unable to read APK file: {exc}"
        ) from exc


# ============================================================
# ANDROID METADATA EXTRACTION
# ============================================================

def _extract_metadata(
    apk: APK
) -> dict[str, Any]:

    permissions = _safe_call(
        apk, "get_permissions", []
    )

    activities = _safe_call(
        apk, "get_activities", []
    )

    services = _safe_call(
        apk, "get_services", []
    )

    receivers = _safe_call(
        apk, "get_receivers", []
    )

    providers = _safe_call(
        apk, "get_providers", []
    )

    # IMPORTANT:
    # Preserve list values instead of converting them to strings.

    if not isinstance(permissions, list):
        permissions = []

    if not isinstance(activities, list):
        activities = []

    if not isinstance(services, list):
        services = []

    if not isinstance(receivers, list):
        receivers = []

    if not isinstance(providers, list):
        providers = []

    return {

        "package_name": _safe_call(
            apk, "get_package"
        ),

        "app_name": _safe_call(
            apk, "get_app_name"
        ),

        "version_name": _safe_call(
            apk, "get_androidversion_name"
        ),

        "version_code": _safe_call(
            apk, "get_androidversion_code"
        ),

        "min_sdk_version": _safe_call(
            apk, "get_min_sdk_version"
        ),

        "target_sdk_version": _safe_call(
            apk, "get_target_sdk_version"
        ),

        "permissions": permissions,

        "permission_count": len(permissions),

        "activities": activities,

        "activity_count": len(activities),

        "services": services,

        "service_count": len(services),

        "receivers": receivers,

        "receiver_count": len(receivers),

        "providers": providers,

        "provider_count": len(providers)

    }


# ============================================================
def _analyze_apk_signing(apk: APK) -> dict[str, Any]:
    """Extract APK signing information without claiming authenticity."""

    result = {
        "signature_present": False,
        "signing_schemes": [],
        "certificate_count": 0,
        "certificates": [],
        "signature_validation": "NOT_PERFORMED",
        "authenticity_status": "UNKNOWN",
    }

    try:
        schemes = {
            "v1": apk.is_signed_v1,
            "v2": apk.is_signed_v2,
            "v3": apk.is_signed_v3,
            "v3.1": apk.is_signed_v31,
        }

        for name, check in schemes.items():
            try:
                if check():
                    result["signing_schemes"].append(name)
            except Exception:
                continue

        result["signature_present"] = bool(
            result["signing_schemes"]
        )

        certificates = apk.get_certificates()

        for cert in certificates:
            certificate_bytes = cert.dump()

            result["certificates"].append({
                "sha256_fingerprint": hashlib.sha256(
                    certificate_bytes
                ).hexdigest(),
                "subject": str(cert.subject.native),
                "issuer": str(cert.issuer.native),
                "serial_number": str(
                    cert["tbs_certificate"]["serial_number"].native
                ),
            })

        result["certificate_count"] = len(
            result["certificates"]
        )

    except Exception as exc:
        result["extraction_error"] = str(exc)

    return result


# MANIFEST SECURITY ANALYSIS
# ============================================================

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _android_attr(element: Any, name: str) -> str | None:
    """Read an Android namespaced manifest attribute."""
    if element is None:
        return None

    value = element.get(f"{ANDROID_NS}{name}")

    if value is None:
        return None

    return str(value)


def _parse_bool(value: str | None) -> bool | None:
    if value is None:
        return None

    return value.strip().lower() in ("true", "1")


def _analyze_manifest_security(
    apk: APK,
    target_sdk: Any = None
) -> dict[str, Any]:
    """
    Inspect AndroidManifest.xml for externally accessible
    components, missing permissions, intent filters and boot receivers.
    """

    components = []
    findings = []
    warnings = []

    try:
        manifest = apk.get_android_manifest_xml()

        if manifest is None:
            raise ValueError("Manifest XML could not be parsed.")

        application = manifest.find("application")

        if application is None:
            raise ValueError("Application element is missing.")

        try:
            sdk = int(target_sdk) if target_sdk is not None else 0
        except (TypeError, ValueError):
            sdk = 0

        component_tags = {
            "activity",
            "activity-alias",
            "service",
            "receiver",
            "provider",
        }

        boot_actions = {
            "android.intent.action.BOOT_COMPLETED",
            "android.intent.action.LOCKED_BOOT_COMPLETED",
            "android.intent.action.QUICKBOOT_POWERON",
        }

        for element in list(application):

            component_type = element.tag.split("}")[-1]

            if component_type not in component_tags:
                continue

            name = _android_attr(element, "name")

            if not name:
                continue

            filters = []

            for intent_filter in element.findall("intent-filter"):

                filter_data = {
                    "actions": [],
                    "categories": [],
                    "data": [],
                }

                for action in intent_filter.findall("action"):
                    action_name = _android_attr(action, "name")
                    if action_name:
                        filter_data["actions"].append(action_name)

                for category in intent_filter.findall("category"):
                    category_name = _android_attr(category, "name")
                    if category_name:
                        filter_data["categories"].append(category_name)

                for data_element in intent_filter.findall("data"):

                    data_attributes = {}

                    for attribute in (
                        "scheme",
                        "host",
                        "port",
                        "path",
                        "pathPrefix",
                        "pathPattern",
                        "mimeType",
                    ):
                        value = _android_attr(data_element, attribute)

                        if value:
                            data_attributes[attribute] = value

                    if data_attributes:
                        filter_data["data"].append(data_attributes)

                filters.append(filter_data)

            explicit_exported = _parse_bool(
                _android_attr(element, "exported")
            )

            application_permission = _android_attr(
                application, "permission"
            )

            declared_permission = _android_attr(
                element, "permission"
            )

            declared_read_permission = _android_attr(
                element, "readPermission"
            )

            declared_write_permission = _android_attr(
                element, "writePermission"
            )

            effective_permission = (
                declared_permission or application_permission
            )

            effective_read_permission = (
                declared_read_permission
                or declared_permission
                or application_permission
            )

            effective_write_permission = (
                declared_write_permission
                or declared_permission
                or application_permission
            )

            has_intent_filter = bool(filters)

            # Determine effective exported status.
            if explicit_exported is not None:
                exported = explicit_exported
                exported_source = "explicit"

            elif component_type == "provider":
                # Providers default to exported only on older Android.
                exported = sdk <= 16
                exported_source = "platform_default"

            else:
                exported = has_intent_filter
                exported_source = "intent_filter_default"

            actions = [
                action
                for item in filters
                for action in item["actions"]
            ]

            is_boot_receiver = (
                component_type == "receiver"
                and bool(set(actions) & boot_actions)
            )

            component = {
                "name": name,
                "type": component_type,
                "exported": exported,
                "exported_source": exported_source,
                "explicit_exported": explicit_exported,
                "permission": effective_permission,
                "declared_permission": declared_permission,
                "application_permission": application_permission,
                "read_permission": effective_read_permission,
                "write_permission": effective_write_permission,
                "declared_read_permission": declared_read_permission,
                "declared_write_permission": declared_write_permission,
                "has_intent_filter": has_intent_filter,
                "intent_filters": filters,
                "is_boot_receiver": is_boot_receiver,
            }

            components.append(component)

            # Exported components are not automatically vulnerable.
            # Public accessibility alone is informational.

            if exported:

                if component_type == "provider":

                    missing_read_protection = (
                        not effective_read_permission
                    )

                    missing_write_protection = (
                        not effective_write_permission
                    )

                    if (
                        missing_read_protection
                        or missing_write_protection
                    ):

                        findings.append({
                            "type": "manifest_security",
                            "id": "exported_provider_without_permission",
                            "severity": "MEDIUM",
                            "score": 8,
                            "component": name,
                            "component_type": component_type,
                            "description": (
                                "Exported content provider lacks "
                                "read or write permission protection."
                            ),
                            "evidence": {
                                "exported": True,
                                "read_protected": not missing_read_protection,
                                "write_protected": not missing_write_protection,
                                "read_permission": effective_read_permission,
                                "write_permission": effective_write_permission,
                            },
                        })

                elif not effective_permission:

                    findings.append({
                        "type": "manifest_security",
                        "id": "exported_component_publicly_accessible",
                        "severity": "INFO",
                        "score": 0,
                        "component": name,
                        "component_type": component_type,
                        "description": (
                            "Component is externally accessible. "
                            "Review its functionality and input validation."
                        ),
                        "evidence": {
                            "exported": True,
                            "permission": effective_permission,
                            "intent_filter_count": len(filters),
                        },
                    })
            # Informational boot receiver indicator.
            if is_boot_receiver:

                findings.append({
                    "type": "manifest_security",
                    "id": "boot_receiver_detected",
                    "severity": "INFO",
                    "score": 0,
                    "component": name,
                    "component_type": "receiver",
                    "description": (
                        "Receiver listens for a device boot event."
                    ),
                    "evidence": actions,
                })

            # Android 12+ requires explicit exported declaration
            # for components with intent filters.
            if (
                sdk >= 31
                and has_intent_filter
                and explicit_exported is None
            ):

                warnings.append({
                    "type": "manifest_configuration",
                    "id": "missing_explicit_exported_attribute",
                    "component": name,
                    "description": (
                        "Component has an intent filter but does not "
                        "declare android:exported explicitly."
                    ),
                })

    except Exception as exc:

        logger.warning(
            "Manifest security analysis failed: %s",
            exc
        )

        return {
            "analysis_completed": False,
            "component_count": 0,
            "components": [],
            "exported_components": [],
            "findings": [],
            "warnings": [{
                "id": "manifest_analysis_failed",
                "detail": str(exc),
            }],
            "raw_score": 0,
        }

    exported_components = [
        component
        for component in components
        if component["exported"]
    ]

    return {
        "analysis_completed": True,

        "component_count": len(components),

        "exported_component_count": len(exported_components),

        "exported_components": exported_components,

        "components": components,

        "boot_receiver_count": sum(
            component["is_boot_receiver"]
            for component in components
        ),

        "findings": findings[:MAX_FINDINGS],

        "warnings": warnings[:MAX_FINDINGS],

        "raw_score": sum(
            finding["score"]
            for finding in findings
        ),

        "note": (
            "Exported components are not inherently malicious. "
            "Accessibility and declared permissions must be reviewed "
            "in application context."
        ),
    }

# ============================================================
# PERMISSION-TO-API CONTEXT MAPPING
# ============================================================

PERMISSION_API_INDICATORS = {
    "android.permission.CAMERA": [
        r"Landroid/hardware/Camera;",
        r"Landroid/hardware/camera2/CameraManager;",
        r"Landroid/hardware/camera2/CameraDevice;",
    ],
    "android.permission.READ_EXTERNAL_STORAGE": [
        r"Landroid/os/Environment;->getExternalStorage",
    ],
    "android.permission.REQUEST_INSTALL_PACKAGES": [
        r"Landroid/content/pm/PackageInstaller;",
        r"android\.intent\.action\.INSTALL_PACKAGE",
        r"REQUEST_INSTALL_PACKAGES",
    ],
}


# ============================================================
# PERMISSION ANALYSIS
# ============================================================

def _analyze_permissions(
    permissions: list[str],
    dex_api_references: dict[str, list[str]] | None = None,
    dex_scan_complete: bool = False
) -> dict[str, Any]:

    findings = []
    unknown_permissions = []
    permission_context = []

    dex_api_references = dex_api_references or {}

    score = 0

    for permission in sorted(set(permissions)):

        if permission in PERMISSION_API_INDICATORS:
            evidence = dex_api_references.get(permission, [])

            if evidence:
                context_status = "API_REFERENCE_FOUND"
            elif dex_scan_complete:
                context_status = "NO_API_REFERENCE_FOUND"
            else:
                context_status = "INCONCLUSIVE"

            permission_context.append({
                "permission": permission,
                "status": context_status,
                "api_evidence": evidence[:5],
                "note": (
                    "Static API references are supporting evidence only; "
                    "they do not prove runtime permission usage."
                )
            })

        rule = PERMISSION_RISK.get(permission)

        if not rule:

            unknown_permissions.append(permission)

            continue

        severity, points, description = rule

        if points:

            findings.append({

                "type": "permission",

                "id": permission,

                "severity": severity,

                "score": points,

                "description": description,

                "evidence": permission

            })

            score += points

    return {

        "permission_count": len(permissions),

        "high_risk_permissions": [
            item["id"]
            for item in findings
            if item["severity"] == "HIGH"
        ],

        "medium_risk_permissions": [
            item["id"]
            for item in findings
            if item["severity"] == "MEDIUM"
        ],

        "low_risk_permissions": [
            item["id"]
            for item in findings
            if item["severity"] == "LOW"
        ],

        "findings": findings,

        "permission_context": permission_context,

        "unknown_permissions": unknown_permissions[:100],

        "note": (
            "Permission presence is a capability indicator, "
            "not proof of abuse."
        ),

        "raw_score": score

    }


# ============================================================
# DEX STATIC STRING ANALYSIS
# ============================================================

def _scan_dex_strings(
    file_path: str | Path,
    dex_names: list[str]
) -> dict[str, Any]:

    findings = []

    urls = set()

    permission_api_references = {
        permission: set()
        for permission in PERMISSION_API_INDICATORS
    }

    scanned_files = []

    skipped_files = []

    total_scanned = 0

    try:

        with zipfile.ZipFile(file_path, "r") as archive:

            for dex_name in dex_names[:MAX_DEX_FILES]:

                info = archive.getinfo(dex_name)

                if info.file_size > MAX_DEX_SCAN_BYTES:

                    skipped_files.append({

                        "file": dex_name,

                        "reason": "DEX exceeds scan-size limit"

                    })

                    continue

                data = archive.read(dex_name)

                total_scanned += len(data)

                scanned_files.append(dex_name)

                # Extract URLs

                for match in URL_PATTERN.findall(data):

                    try:

                        url = match.decode(
                            "utf-8",
                            errors="ignore"
                        ).rstrip(".,);]}")

                        parsed = urlparse(url)

                        if (
                            parsed.scheme in ("http", "https")
                            and parsed.netloc
                        ):

                            urls.add(url[:2048])

                    except Exception:
                        continue

                # Search API and behavior indicators

                text = data.decode(
                    "latin-1",
                    errors="ignore"
                )

                for permission, patterns in PERMISSION_API_INDICATORS.items():
                    matched_api = [
                        pattern
                        for pattern in patterns
                        if re.search(pattern, text, re.IGNORECASE)
                    ]

                    permission_api_references[permission].update(
                        matched_api
                    )

                for rule in DEX_INDICATORS:

                    matched = [

                        pattern
                        for pattern in rule["patterns"]
                        if re.search(
                            pattern,
                            text,
                            re.IGNORECASE
                        )

                    ]

                    if matched:

                        findings.append({

                            "type": "dex_static_reference",

                            "id": rule["id"],

                            "severity": rule["severity"],

                            "score": rule["score"],

                            "description": rule["description"],

                            "evidence": matched[:5],

                            "dex_file": dex_name

                        })

    except (
        OSError,
        zipfile.BadZipFile,
        KeyError
    ) as exc:

        logger.warning(
            "DEX scan could not complete: %s",
            exc
        )

        skipped_files.append({

            "reason": "DEX scan error",

            "detail": str(exc)

        })

    # Remove duplicate indicator IDs

    unique_findings = {}

    for item in findings:

        unique_findings.setdefault(
            item["id"],
            item
        )

    suspicious_urls = [

        url
        for url in sorted(urls)
        if any(
            term in url.lower()
            for term in SUSPICIOUS_URL_TERMS
        )

    ]

    return {

        "scanned_dex_files": scanned_files,

        "skipped_dex_files": skipped_files,

        "bytes_scanned": total_scanned,

        "findings": list(
            unique_findings.values()
        )[:MAX_FINDINGS],

        "extracted_urls": sorted(urls)[:MAX_URLS],

        "suspicious_hosting_url_candidates": (
            suspicious_urls[:MAX_URLS]
        ),

        "permission_api_references": {
            permission: sorted(references)
            for permission, references in permission_api_references.items()
        },

        "scan_complete": (
            bool(scanned_files)
            and not skipped_files
            and len(dex_names) <= MAX_DEX_FILES
        ),

        "note": (
            "DEX string matching is heuristic. "
            "References may be unused or belong to legitimate libraries."
        )

    }


# ============================================================
# RISK ASSESSMENT ENGINE
# ============================================================


def _calculate_risk(
    permission_findings: list[dict[str, Any]],
    dex_findings: list[dict[str, Any]],
    manifest_findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """Calculate risk using correlated evidence and separate permission exposure."""

    def safe_score(item: dict[str, Any]) -> int:
        try:
            return max(0, int(item.get("score", 0)))
        except (TypeError, ValueError):
            return 0

    permissions = {}
    for item in permission_findings:
        permission_id = str(item.get("id", ""))
        if permission_id:
            permissions[permission_id] = max(
                permissions.get(permission_id, 0),
                safe_score(item)
            )

    permission_ids = set(permissions)
    permission_exposure_score = min(100, sum(permissions.values()))

    if permission_exposure_score >= 60:
        permission_exposure_level = "HIGH"
    elif permission_exposure_score >= 30:
        permission_exposure_level = "MEDIUM"
    elif permission_exposure_score > 0:
        permission_exposure_level = "LOW"
    else:
        permission_exposure_level = "INFO"

    dex_by_id = {}
    for item in dex_findings:
        indicator_id = str(item.get("id", ""))
        if indicator_id and indicator_id not in dex_by_id:
            dex_by_id[indicator_id] = item

    dex_ids = set(dex_by_id)
    correlated_permission_score = 0
    correlated_permission_evidence = []

    sms_permissions = {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
    }

    if permission_ids.intersection(sms_permissions) and "sms_api_reference" in dex_ids:
        correlated_permission_score += 8
        correlated_permission_evidence.append(
            "SMS permission and SMS API reference"
        )

    if (
        "android.permission.BIND_ACCESSIBILITY_SERVICE" in permission_ids
        and "accessibility_capability" in dex_ids
    ):
        correlated_permission_score += 6
        correlated_permission_evidence.append(
            "Accessibility permission and accessibility API reference"
        )

    if (
        "android.permission.BIND_DEVICE_ADMIN" in permission_ids
        and "device_admin_reference" in dex_ids
    ):
        correlated_permission_score += 5
        correlated_permission_evidence.append(
            "Device-admin permission and device-admin API reference"
        )

    correlated_permission_score = min(25, correlated_permission_score)

    dex_score = 0
    if (
        "dynamic_code_loading" in dex_ids
        and "runtime_command_execution" in dex_ids
    ):
        dex_score = 4

    manifest_score = 0
    manifest_seen = set()

    for item in manifest_findings:
        finding_id = str(item.get("id", ""))
        component = str(item.get("component", ""))
        dedupe_key = (finding_id, component)

        if dedupe_key in manifest_seen:
            continue
        manifest_seen.add(dedupe_key)

        severity = str(item.get("severity", "")).upper()
        original_score = safe_score(item)

        if severity == "CRITICAL":
            weight = max(12, original_score)
        elif severity == "HIGH":
            weight = max(8, round(original_score * 0.75))
        elif severity == "MEDIUM":
            weight = min(8, max(3, round(original_score * 0.65)))
        elif severity == "LOW":
            weight = min(3, round(original_score * 0.5))
        else:
            weight = 0

        manifest_score += weight

    manifest_score = min(20, manifest_score)

    score = min(
        100,
        correlated_permission_score + dex_score + manifest_score
    )

    if score >= 60:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "INFO"

    if score >= 30:
        verdict = (
            "Multiple correlated security indicators detected; "
            "manual review is recommended."
        )
    elif score > 0:
        verdict = (
            "Some security indicators require review. "
            "No malicious behaviour is confirmed."
        )
    else:
        verdict = (
            "No scored correlated indicators or manifest security "
            "issues were detected. This does not establish APK safety."
        )

    return {
        "risk_score": score,
        "risk_level": level,
        "score_breakdown": {
            "permission_contribution": correlated_permission_score,
            "dex_static_reference_contribution": dex_score,
            "manifest_security_contribution": manifest_score,
            "permission_exposure_score": permission_exposure_score,
            "dex_reference_count": len(dex_ids),
        },
        "permission_exposure_score": permission_exposure_score,
        "permission_exposure_level": permission_exposure_level,
        "correlated_permission_evidence": correlated_permission_evidence,
        "finding_count": (
            len(permission_findings)
            + len(dex_findings)
            + len(manifest_findings)
        ),
        "verdict": verdict,
        "limitation": (
            "This is a heuristic static assessment. Permission and API "
            "correlations do not prove runtime abuse. Generic DEX references "
            "may belong to legitimate libraries. The analyzer does not "
            "perform full control-flow analysis or dynamic execution."
        )
    }






# ============================================================
# MAIN APK ANALYZER
# ============================================================

def analyze_apk(
    file_path: str | Path
) -> dict[str, Any]:

    """
    Analyze an APK without installing or executing it.

    Returns a JSON-serializable dictionary.

    A successful result means analysis completed,
    not that the APK is safe.
    """

    try:

        path = Path(file_path)

        # Phase 1: File validation

        file_info = _get_file_info(path)

        # Phase 2: ZIP structure validation

        structure = _validate_apk_structure(path)

        # Phase 3: SHA-256 fingerprint

        sha256 = _calculate_sha256(path)

        # Phase 4: Androguard parsing

        apk = APK(str(path))

        if not apk.is_valid_APK():

            raise APKAnalysisError(
                "Androguard could not validate this APK."
            )

        
        # Phase 5: Metadata extraction

        metadata = _extract_metadata(apk)

        # Phase 5A: APK signing information
        signature_analysis = _analyze_apk_signing(apk)


        # Phase 6: DEX static analysis

        dex_analysis = _scan_dex_strings(
            path,
            structure["dex_files"]
        )

        # Phase 7: Permission analysis with DEX context

        permission_analysis = _analyze_permissions(
            metadata["permissions"],
            dex_analysis["permission_api_references"],
            dex_analysis["scan_complete"]
        )

        # Phase 8: Manifest security analysis

        manifest_analysis = _analyze_manifest_security(
            apk,
            metadata["target_sdk_version"]
        )

        # Phase 9: Warnings

        warnings = []

        if not structure["dex_present"]:
            warnings.append(
                "No DEX bytecode file was found."
            )

        if not metadata["package_name"]:
            warnings.append(
                "Package name could not be extracted."
            )

        if not metadata["app_name"]:
            warnings.append(
                "Application name could not be extracted."
            )

        if dex_analysis["skipped_dex_files"]:
            warnings.append(
                "One or more DEX files could not be scanned."
            )

        if not metadata["permissions"]:
            warnings.append(
                "No permissions were extracted; verify manifest parsing."
            )

        if not manifest_analysis["analysis_completed"]:
            warnings.append(
                "Manifest security analysis could not be completed."
            )

        for item in manifest_analysis["warnings"]:
            warnings.append(
                "Manifest warning: "
                + str(item.get("description", item.get("detail", item.get("id"))))
            )

        # Phase 10: Risk assessment

        risk = _calculate_risk(
            permission_analysis["findings"],
            dex_analysis["findings"],
            manifest_analysis["findings"]
        )

        # Phase 11: Combined findings

        findings = (
            permission_analysis["findings"]
            + dex_analysis["findings"]
            + manifest_analysis["findings"]
        )[:MAX_FINDINGS]


        return {

            "success": True,

            "analysis_type": "apk_static_analysis",

            "phase": 1,

            "status": "completed",

            "analysis_scope": "static_only",

            "execution_performed": False,

            "file_information": file_info,

            "file_fingerprint": {

                "algorithm": "SHA-256",

                "hash": sha256

            },

            "apk_structure": structure,

            "application_metadata": metadata,
            "signature_analysis": signature_analysis,


            "permission_analysis": permission_analysis,

            "manifest_analysis": manifest_analysis,

            "dex_analysis": dex_analysis,

            "security_assessment": risk,

            "findings": findings,

            "validation": {

                "file_valid": True,

                "apk_structure_valid": True,

                "androguard_parsing_valid": True,

                "metadata_extracted": True

            },

            "warnings": warnings,

            "next_phase": (
                "manifest_component_and_advanced_dex_analysis"
            )

        }

    except APKAnalysisError as exc:

        return {

            "success": False,

            "analysis_type": "apk_static_analysis",

            "phase": 1,

            "status": "failed",

            "error": str(exc)

        }

    except Exception:

        logger.exception(
            "Unexpected APK analysis error."
        )

        return {

            "success": False,

            "analysis_type": "apk_static_analysis",

            "phase": 1,

            "status": "failed",

            "error": (
                "Unexpected error during APK analysis. "
                "Check backend logs."
            )

        }
