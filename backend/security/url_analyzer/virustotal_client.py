
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
from urllib.parse import quote, urlparse

import httpx
from dotenv import load_dotenv


# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parents[2]
load_dotenv(dotenv_path=BASE_DIR / ".env")

API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

BASE_URL = "https://www.virustotal.com/api/v3"

MAX_REQUESTS_PER_MINUTE = 4
MAX_REQUESTS_PER_DAY = 500

REQUEST_TIMEOUT = 20.0
CACHE_TTL = 900
PENDING_TTL = 86400

STATE_FILE = Path(__file__).with_name(
    ".virustotal_usage.json"
)

PENDING_FILE = Path(__file__).with_name(
    ".virustotal_pending.json"
)

_lock = threading.RLock()

_cache: Dict[str, Dict[str, Any]] = {}
_pending: Dict[str, Dict[str, Any]] = {}


# =========================================================
# PERSISTENT JSON HELPERS
# =========================================================

def _read_json(path: Path, default: dict) -> dict:
    if not path.exists():
        return default.copy()

    try:
        data = json.loads(path.read_text(encoding="utf-8"))

        if isinstance(data, dict):
            return data

    except (OSError, json.JSONDecodeError):
        pass

    return default.copy()


def _write_json(path: Path, data: dict) -> None:
    temp_file = path.with_suffix(".tmp")

    temp_file.write_text(
        json.dumps(data, indent=2),
        encoding="utf-8",
    )

    temp_file.replace(path)


# =========================================================
# QUOTA MANAGEMENT
# =========================================================

def _load_state() -> dict:
    default = {
        "date": datetime.now(timezone.utc).date().isoformat(),
        "daily_count": 0,
        "request_times": [],
    }

    if not STATE_FILE.exists():
        return default

    try:
        data = json.loads(
            STATE_FILE.read_text(encoding="utf-8")
        )

        if not isinstance(data, dict):
            raise ValueError("Invalid quota state")

        return data

    except (OSError, json.JSONDecodeError, ValueError):
        raise RuntimeError(
            "VirusTotal quota state is unreadable. "
            "Request blocked to prevent quota reset."
        )


def _reserve_request() -> tuple[bool, str]:

    now = time.time()

    today = datetime.now(
        timezone.utc
    ).date().isoformat()

    with _lock:

        try:
            state = _load_state()

            if state.get("date") != today:
                state = {
                    "date": today,
                    "daily_count": 0,
                    "request_times": [],
                }

            daily_count = state.get("daily_count", 0)

            if (
                not isinstance(daily_count, int)
                or isinstance(daily_count, bool)
                or daily_count < 0
            ):
                return False, "Invalid VirusTotal quota state"

            timestamps = []

            for item in state.get("request_times", []):

                timestamp = float(item)

                if now - timestamp < 60:
                    timestamps.append(timestamp)

            if daily_count >= MAX_REQUESTS_PER_DAY:
                return False, "Daily VirusTotal request limit reached"

            if len(timestamps) >= MAX_REQUESTS_PER_MINUTE:
                return False, "VirusTotal rate limit reached (4 requests/minute)"

            timestamps.append(now)

            state["request_times"] = timestamps
            state["daily_count"] = daily_count + 1
            state["date"] = today

            _write_json(STATE_FILE, state)

            return True, "Request allowed"

        except (OSError, ValueError, RuntimeError):
            return False, "Unable to safely update VirusTotal quota"


# =========================================================
# PENDING ANALYSIS PERSISTENCE
# =========================================================

def _load_pending() -> None:

    global _pending

    with _lock:

        data = _read_json(
            PENDING_FILE,
            {}
        )

        now = time.time()

        _pending = {
            key: value
            for key, value in data.items()
            if (
                isinstance(value, dict)
                and isinstance(value.get("analysis_id"), str)
                and isinstance(value.get("time"), (int, float))
                and now - value["time"] < PENDING_TTL
            )
        }


def _save_pending() -> None:

    with _lock:
        _write_json(
            PENDING_FILE,
            _pending
        )


_load_pending()


# =========================================================
# RESPONSE HELPERS
# =========================================================

def _failure(status: str, message: str) -> dict:

    return {
        "success": False,
        "provider": "VirusTotal",
        "status": status,
        "error": message,
        "available": False,
    }


def _pending_result(
    analysis_id: str,
    message: str = "Analysis is still processing",
) -> dict:

    return {
        "success": True,
        "provider": "VirusTotal",
        "status": "pending",
        "analysis_id": analysis_id,
        "message": message,
        "available": False,
        "cached": False,
    }


def _valid_url(url: str) -> bool:

    try:
        parsed = urlparse(url)

        return (
            parsed.scheme.lower() in ("http", "https")
            and bool(parsed.hostname)
            and not any(char.isspace() for char in url)
            and parsed.username is None
            and parsed.password is None
        )

    except Exception:
        return False


def _cache_key(url: str) -> str:

    return hashlib.sha256(
        url.encode("utf-8")
    ).hexdigest()


def _safe_int(value: Any) -> int:

    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _extract_statistics(data: dict) -> dict:

    attributes = data.get(
        "data", {}
    ).get(
        "attributes", {}
    )

    stats = attributes.get("stats", {})

    return {
        "malicious": _safe_int(stats.get("malicious")),
        "suspicious": _safe_int(stats.get("suspicious")),
        "harmless": _safe_int(stats.get("harmless")),
        "undetected": _safe_int(stats.get("undetected")),
        "timeout": _safe_int(stats.get("timeout")),
    }


# =========================================================
# API REQUEST
# =========================================================

def _api_request(
    method: str,
    endpoint: str,
    **kwargs
):

    allowed, message = _reserve_request()

    if not allowed:
        return None, message

    headers = {
        "x-apikey": API_KEY,
        "accept": "application/json",
    }

    try:

        response = httpx.request(
            method,
            f"{BASE_URL}{endpoint}",
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
            **kwargs,
        )

        if response.status_code == 429:
            return None, "VirusTotal API rate limit exceeded"

        if response.status_code in (401, 403):
            return None, "VirusTotal API authentication or permission failed"

        response.raise_for_status()

        return response.json(), None

    except httpx.TimeoutException:
        return None, "VirusTotal API request timed out"

    except httpx.HTTPStatusError as error:
        return None, (
            f"VirusTotal HTTP error: "
            f"{error.response.status_code}"
        )

    except (httpx.RequestError, ValueError):
        return None, "VirusTotal API connection or response error"


# =========================================================
# COMPLETED REPORT HANDLING
# =========================================================

def _build_completed_result(
    url: str,
    analysis_id: str,
    report: dict,
) -> dict:

    statistics = _extract_statistics(report)

    return {
        "success": True,
        "provider": "VirusTotal",
        "status": "completed",
        "analysis_id": analysis_id,
        "url": url,
        "statistics": statistics,
        "available": True,
        "cached": False,
        "message": "VirusTotal analysis completed",
    }


# =========================================================
# PENDING REPORT RETRIEVAL
# =========================================================

def _retrieve_pending_report(
    url: str,
    key: str,
    analysis_id: str,
) -> dict:

    report, error = _api_request(
        "GET",
        f"/analyses/{quote(analysis_id, safe='')}",
    )

    if error:

        return _pending_result(
            analysis_id,
            error,
        )

    attributes = report.get(
        "data", {}
    ).get(
        "attributes", {}
    )

    status = attributes.get(
        "status",
        "unknown",
    )

    if status != "completed":

        return _pending_result(
            analysis_id,
            f"VirusTotal analysis status: {status}",
        )

    result = _build_completed_result(
        url,
        analysis_id,
        report,
    )

    with _lock:

        _pending.pop(key, None)

        _write_json(
            PENDING_FILE,
            _pending,
        )

        _cache[key] = {
            "time": time.time(),
            "result": result,
        }

    return result


# =========================================================
def poll_url(url: str) -> dict:

    url = url.strip() if isinstance(url, str) else ""

    if not url or len(url) > 4096 or not _valid_url(url):
        return _failure(
            "invalid_url",
            "A valid HTTP or HTTPS URL is required",
        )

    if not API_KEY:
        return _failure(
            "not_configured",
            "VirusTotal API key is not configured",
        )

    key = _cache_key(url)
    now = time.time()

    with _lock:
        cached = _cache.get(key)

        if cached and now - cached["time"] < CACHE_TTL:
            result = dict(cached["result"])
            result["cached"] = True
            return result

        pending = _pending.get(key)

        if not pending:
            return _failure(
                "not_found",
                "No pending VirusTotal analysis found for this URL",
            )

        if now - pending["time"] >= PENDING_TTL:
            _pending.pop(key, None)
            _write_json(PENDING_FILE, _pending)

            return _failure(
                "expired",
                "Pending VirusTotal analysis has expired",
            )

        analysis_id = pending["analysis_id"]

    return _retrieve_pending_report(
        url,
        key,
        analysis_id,
    )

# URL SCANNING
# =========================================================

def scan_url(url: str) -> dict:

    url = url.strip() if isinstance(url, str) else ""

    if (
        not url
        or len(url) > 4096
        or not _valid_url(url)
    ):
        return _failure(
            "invalid_url",
            "A valid HTTP or HTTPS URL is required",
        )

    if not API_KEY:
        return _failure(
            "not_configured",
            "VirusTotal API key is not configured",
        )

    key = _cache_key(url)
    now = time.time()

    # -----------------------------------------------------
    # 1. Check completed cache
    # -----------------------------------------------------

    with _lock:

        cached = _cache.get(key)

        if (
            cached
            and now - cached["time"] < CACHE_TTL
        ):

            result = dict(cached["result"])
            result["cached"] = True

            return result

    # -----------------------------------------------------
    # 2. Check existing pending analysis
    # -----------------------------------------------------

    with _lock:
        pending = _pending.get(key)

    if pending:

        if now - pending["time"] < PENDING_TTL:

            return _pending_result(
                pending["analysis_id"],
                "URL analysis is already submitted and pending.",
            )

        with _lock:

            _pending.pop(key, None)
            _write_json(PENDING_FILE, _pending)

    # -----------------------------------------------------
    # 3. Submit a new URL analysis
    # -----------------------------------------------------

    submission, error = _api_request(
        "POST",
        "/urls",
        data={
            "url": url,
        },
    )

    if error:
        return _failure(
            "unavailable",
            error,
        )

    analysis_id = (
        submission.get("data", {}).get("id")
        if isinstance(submission, dict)
        else None
    )

    if not analysis_id:

        return _failure(
            "invalid_response",
            "VirusTotal did not return an analysis ID",
        )

    # -----------------------------------------------------
    # 4. Save pending ID before fetching report
    # -----------------------------------------------------

    with _lock:

        _pending[key] = {
            "analysis_id": analysis_id,
            "time": time.time(),
        }

        try:
            _write_json(
                PENDING_FILE,
                _pending,
            )

        except OSError:
            return _failure(
                "storage_error",
                "Unable to save pending VirusTotal analysis",
            )

    # -----------------------------------------------------
    # 5. Return pending without consuming another API request
    # -----------------------------------------------------

    return _pending_result(
        analysis_id,
        "URL submitted successfully. Analysis is pending.",
    )
