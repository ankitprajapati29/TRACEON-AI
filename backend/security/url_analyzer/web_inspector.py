"""
TRACEON AI - Web Inspector
Advanced, bounded, evidence-based website inspection.

Security:
- Blocks localhost/private/reserved IP targets
- Resolves and validates destination IPs
- Pins connections to validated IPs
- Revalidates every redirect
- Allows only HTTP/HTTPS on ports 80/443
- Limits redirects, timeouts and response size
- Does not execute JavaScript
- Does not automatically download files

This module collects evidence only. It does NOT produce a final
malicious/benign verdict or risk score.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import http.client
import json
import re
import time
import urllib.parse
import certifi

from urllib.parse import urlparse, urljoin, urlunparse
from html.parser import HTMLParser
from typing import Any, Dict, List, Tuple


# ============================================================
# CONFIG
# ============================================================

REQUEST_TIMEOUT = 4
MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 1_500_000
MAX_TEXT_LENGTH = 100_000
MAX_ITEMS = 100

USER_AGENT = "TRACEON-AI-WebInspector/2.0"
ALLOWED_PORTS = {80, 443}


# ============================================================
# INDICATOR PATTERNS
# ============================================================

SUSPICIOUS_CONTENT_PATTERNS = {
    "urgency": [
        r"\bact immediately\b",
        r"\bwithin\s+\d+\s+minutes\b",
        r"\baccount suspended\b",
        r"\baccount will be blocked\b",
        r"\bverify immediately\b",
        r"\burgent action required\b",
        r"\baction required\b",
    ],
    "credential_request": [
        r"\benter your password\b",
        r"\bconfirm your password\b",
        r"\bverify your account\b",
        r"\bverify your identity\b",
        r"\bconfirm your identity\b",
        r"\benter otp\b",
        r"\benter verification code\b",
        r"\bsecurity code\b",
    ],
    "payment_request": [
        r"\bpay now\b",
        r"\bpayment required\b",
        r"\bpay verification fee\b",
        r"\bprocessing fee\b",
        r"\bpay delivery fee\b",
        r"\bupdate payment\b",
        r"\bpayment failed\b",
    ],
    "prize_claim": [
        r"\byou have won\b",
        r"\bclaim your prize\b",
        r"\bclaim reward\b",
        r"\blucky winner\b",
        r"\bfree gift\b",
    ],
    "threat": [
        r"\blegal action\b",
        r"\baccount permanently blocked\b",
        r"\baccount terminated\b",
        r"\bpolice action\b",
        r"\bfine will be imposed\b",
    ],
}

SENSITIVE_FIELD_PATTERNS = {
    "password": [r"password", r"passwd", r"pwd"],
    "otp": [
        r"\botp\b",
        r"one.?time.?password",
        r"verification.?code",
        r"security.?code",
        r"auth.?code",
    ],
    "payment_card": [
        r"card.?number",
        r"credit.?card",
        r"debit.?card",
        r"cc.?number",
        r"cvv",
        r"cvc",
        r"expiry",
        r"expiration",
    ],
    "banking": [r"account.?number", r"bank", r"ifsc", r"swift"],
    "upi": [r"\bupi\b", r"vpa", r"virtual.?payment.?address"],
    "identity": [r"aadhaar", r"pan.?number", r"passport", r"national.?id"],
}

SUSPICIOUS_JS_PATTERNS = {
    "location_redirect": [
        r"\bwindow\s*\.\s*location\s*=\s*",
        r"\bdocument\s*\.\s*location\s*=\s*",
        r"\blocation\s*\.\s*replace\s*\(",
        r"\blocation\s*\.\s*assign\s*\(",
    ],

    # Dynamic code execution
    "dynamic_execution": [
        r"\beval\s*\(",
        r"\bnew\s+Function\s*\(",
    ],

    # Potential obfuscation
    "obfuscation": [
        r"\batob\s*\(",
        r"\bfromCharCode\b",
    ],

    # Potential credential collection behavior.
    # .value and submit listeners alone are deliberately excluded.
    "credential_collection": [
        r"querySelector\s*\([^)]*password",
        r"getElementById\s*\([^)]*password",
        r"fetch\s*\([^)]*password",
        r"XMLHttpRequest",
    ],
}


# ============================================================
# HTML PARSER
# ============================================================

class WebsiteHTMLParser(HTMLParser):
    """Extract page evidence without executing JavaScript."""

    def __init__(self):
        super().__init__(convert_charrefs=True)

        self.title = ""
        self.meta = []
        self.forms = []
        self.scripts = []
        self.iframes = []
        self.links = []
        self.text_parts = []

        self._inside_title = False
        self._inside_script = False
        self._inside_style = False

        self._current_form = None
        self._current_script = None
        self._current_iframe = None
        self._current_link = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        tag = tag.lower()

        if tag == "title":
            self._inside_title = True

        elif tag == "style":
            self._inside_style = True

        elif tag == "script":
            self._inside_script = True
            self._current_script = {
                "src": attrs.get("src"),
                "type": attrs.get("type"),
                "inline_content": "",
            }

        elif tag == "meta":
            self.meta.append({
                "name": attrs.get("name"),
                "property": attrs.get("property"),
                "content": attrs.get("content"),
            })

        elif tag == "form":
            self._current_form = {
                "action": attrs.get("action", ""),
                "method": attrs.get("method", "get").lower(),
                "enctype": attrs.get("enctype"),
                "fields": [],
            }

        elif tag in ("input", "textarea", "select", "button"):
            if self._current_form is not None:
                self._current_form["fields"].append({
                    "tag": tag,
                    "type": attrs.get("type", tag).lower(),
                    "name": attrs.get("name"),
                    "id": attrs.get("id"),
                    "autocomplete": attrs.get("autocomplete"),
                    "placeholder": attrs.get("placeholder"),
                    "required": "required" in attrs,
                    "value_present": "value" in attrs,
                })

        elif tag == "iframe":
            self._current_iframe = {
                "src": attrs.get("src"),
                "title": attrs.get("title"),
                "width": attrs.get("width"),
                "height": attrs.get("height"),
                "hidden": (
                    "hidden" in attrs
                    or attrs.get("aria-hidden") == "true"
                    or attrs.get("style", "").replace(" ", "").lower()
                    in ("display:none", "visibility:hidden")
                ),
            }

        elif tag == "a":
            href = attrs.get("href")
            if href:
                self._current_link = {
                    "href": href,
                    "text": "",
                    "rel": attrs.get("rel"),
                }
                self.links.append(self._current_link)

    def handle_endtag(self, tag):
        tag = tag.lower()

        if tag == "title":
            self._inside_title = False

        elif tag == "style":
            self._inside_style = False

        elif tag == "script":
            self._inside_script = False
            if self._current_script is not None:
                self.scripts.append(self._current_script)
                self._current_script = None

        elif tag == "form":
            if self._current_form is not None:
                self.forms.append(self._current_form)
                self._current_form = None

        elif tag == "iframe":
            if self._current_iframe is not None:
                self.iframes.append(self._current_iframe)
                self._current_iframe = None

        elif tag == "a":
            self._current_link = None

    def handle_data(self, data):
        if self._inside_title:
            self.title += data

        if self._inside_script and self._current_script is not None:
            self._current_script["inline_content"] += data

        if not self._inside_script and not self._inside_style:
            text = data.strip()
            if text:
                self.text_parts.append(text)

        if self._current_link is not None:
            self._current_link["text"] += data.strip()


# ============================================================
# UTILITIES
# ============================================================

def _unique(items):
    result = []
    seen = set()

    for item in items:
        key = str(item)
        if key not in seen:
            seen.add(key)
            result.append(item)

    return result


def _safe_hostname(hostname: str) -> bool:
    if not hostname:
        return False

    hostname = hostname.strip().rstrip(".")

    if len(hostname) > 253:
        return False

    if hostname.lower() == "localhost":
        return False

    if hostname.lower().endswith((".localhost", ".local")):
        return False

    if any(ord(c) < 32 for c in hostname):
        return False

    return True


def _validate_ip(ip_value: str) -> Tuple[bool, str]:
    try:
        ip_obj = ipaddress.ip_address(ip_value)

        if not ip_obj.is_global:
            return False, "non_public_ip"

        if ip_obj.is_multicast:
            return False, "multicast_ip"

        if ip_obj.is_loopback:
            return False, "loopback_ip"

        if ip_obj.is_private:
            return False, "private_ip"

        if ip_obj.is_reserved:
            return False, "reserved_ip"

        return True, "public_ip"

    except ValueError:
        return False, "invalid_ip"


def _normalize_url(raw_url: str) -> str:
    raw_url = (raw_url or "").strip()

    if not raw_url:
        raise ValueError("Empty URL")

    if any(ord(ch) < 32 for ch in raw_url):
        raise ValueError("Control characters in URL")

    if len(raw_url) > 4096:
        raise ValueError("URL too long")

    if not re.match(r"^https?://", raw_url, re.IGNORECASE):
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Unsupported URL scheme")

    if not parsed.hostname:
        raise ValueError("Missing hostname")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are blocked")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid URL port")

    port = port or (443 if parsed.scheme.lower() == "https" else 80)

    if port not in ALLOWED_PORTS:
        raise ValueError("Port not allowed")

    hostname = parsed.hostname.lower().rstrip(".")

    if not _safe_hostname(hostname):
        raise ValueError("Unsafe hostname")

    parsed = parsed._replace(
        fragment="",
        scheme=parsed.scheme.lower(),
    )

    if not parsed.path:
        parsed = parsed._replace(path="/")

    return urlunparse(parsed)


# ============================================================
# PINNED DNS OVER HTTPS (CLOUDFLARE)
# ============================================================

class _PinnedDoHConnection(http.client.HTTPSConnection):
    """HTTPS connection to DoH using a pinned resolver IP."""

    def connect(self):
        raw_sock = socket.create_connection(
            ("1.1.1.1", 443),
            timeout=REQUEST_TIMEOUT,
        )

        context = self._context or ssl.create_default_context()

        self.sock = context.wrap_socket(
            raw_sock,
            server_hostname="cloudflare-dns.com",
        )


def _query_cloudflare_doh(hostname: str, record_type: str) -> List[str]:
    connection = None

    try:
        connection = _PinnedDoHConnection(
            "cloudflare-dns.com",
            timeout=REQUEST_TIMEOUT,
            context=ssl.create_default_context(),
        )

        query = urllib.parse.urlencode({
            "name": hostname,
            "type": record_type,
        })

        connection.request(
            "GET",
            f"/dns-query?{query}",
            headers={
                "Accept": "application/dns-json",
                "User-Agent": USER_AGENT,
                "Connection": "close",
            },
        )

        response = connection.getresponse()

        if response.status != 200:
            return []

        raw = response.read(65536)
        payload = json.loads(raw.decode("utf-8"))

        if payload.get("Status") != 0:
            return []

        results = []

        for answer in payload.get("Answer", []):
            address = answer.get("data", "")

            try:
                ip_obj = ipaddress.ip_address(address)
            except ValueError:
                continue

            if record_type == "A" and ip_obj.version != 4:
                continue

            if record_type == "AAAA" and ip_obj.version != 6:
                continue

            valid, reason = _validate_ip(str(ip_obj))

            if not valid:
                raise ValueError(f"Blocked DoH IP: {reason}")

            results.append(str(ip_obj))

        return results

    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass


def _resolve_public_ips(hostname: str) -> List[str]:
    """System DNS first, then pinned Cloudflare DoH."""

    hostname = hostname.strip().rstrip(".").lower()

    # Handle literal IP addresses correctly.
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        valid, reason = _validate_ip(str(literal_ip))

        if not valid:
            raise ValueError(f"Blocked IP address: {reason}")

        return [str(literal_ip)]

    if not _safe_hostname(hostname):
        raise ValueError("Unsafe hostname")

    # 1. System DNS
    try:
        results = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM,
        )

        addresses = _unique([
            result[4][0] for result in results
        ])

        if addresses:
            validated = []

            for address in addresses:
                valid, reason = _validate_ip(address)

                if not valid:
                    raise ValueError(
                        f"Blocked hostname resolution: {reason}"
                    )

                validated.append(address)

            return validated

    except ValueError:
        raise

    except Exception:
        pass

    # 2. Cloudflare DoH fallback
    addresses = []

    for record_type in ("A", "AAAA"):
        try:
            addresses.extend(
                _query_cloudflare_doh(hostname, record_type)
            )
        except ValueError:
            raise
        except Exception:
            continue

    addresses = _unique(addresses)

    if not addresses:
        raise OSError(
            "System DNS failed and Cloudflare DoH "
            "could not resolve public IP addresses"
        )

    return addresses


# ============================================================
# PINNED HTTP CONNECTIONS
# ============================================================

class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname, port, ip_address, timeout):
        super().__init__(hostname, port=port, timeout=timeout)
        self._pinned_ip = ip_address

    def connect(self):
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            timeout=self.timeout,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, port, ip_address, timeout):
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        super().__init__(
            hostname,
            port=port,
            timeout=timeout,
            context=context,
        )

        self._pinned_ip = ip_address

    def connect(self):
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            timeout=self.timeout,
        )

        self.sock = self._context.wrap_socket(
            raw_sock,
            server_hostname=self.host,
        )


# ============================================================
# SAFE HTTP FETCH
# ============================================================

def _safe_headers(headers):
    allowed = {
        "content-type",
        "content-length",
        "content-encoding",
        "location",
        "server",
        "date",
        "cache-control",
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "set-cookie",
    }

    output = {}

    for key in allowed:
        value = headers.get(key)

        if value is not None:
            output[key] = str(value)[:2000]

    return output


def _safe_fetch(url: str) -> Dict[str, Any]:
    """Fetch a URL through a validated, IP-pinned connection."""

    parsed = urlparse(url)

    hostname = parsed.hostname
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)

    resolved_ips = _resolve_public_ips(hostname)
    last_error = None

    for ip_address in resolved_ips[:2]:
        connection = None

        try:
            if scheme == "https":
                connection = _PinnedHTTPSConnection(
                    hostname, port, ip_address, REQUEST_TIMEOUT
                )
            else:
                connection = _PinnedHTTPConnection(
                    hostname, port, ip_address, REQUEST_TIMEOUT
                )

            path = parsed.path or "/"

            if parsed.query:
                path += "?" + parsed.query

            connection.request(
                "GET",
                path,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "text/html,application/xhtml+xml,*/*;q=0.1",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )

            response = connection.getresponse()
            headers = response.headers
            content_type = headers.get("Content-Type", "").lower()

            is_html = (
                "text/html" in content_type
                or "application/xhtml+xml" in content_type
            )

            body = b""
            truncated = False

            if is_html:
                body = response.read(MAX_RESPONSE_BYTES + 1)
                truncated = len(body) > MAX_RESPONSE_BYTES
                body = body[:MAX_RESPONSE_BYTES]

            return {
                "status_code": response.status,
                "reason": response.reason,
                "headers": _safe_headers(headers),
                "content_type": content_type,
                "body": body,
                "truncated": truncated,
                "resolved_ips": resolved_ips,
                "connected_ip": ip_address,
                "error": None,
            }

        except Exception as exc:
            last_error = f"{type(exc).__name__}: {str(exc)[:250]}"

        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass

    raise OSError(last_error or "Connection failed")


# ============================================================
# REDIRECT INSPECTION
# ============================================================

def _inspect_redirects(start_url: str) -> Dict[str, Any]:
    current_url = start_url
    chain = []
    visited = set()
    final_response = None
    redirect_loop = False
    redirect_blocked = None
    limit_reached = False

    for hop in range(MAX_REDIRECTS + 1):
        if current_url in visited:
            redirect_loop = True
            break

        visited.add(current_url)

        fetch_started = time.monotonic()
        response = _safe_fetch(current_url)
        fetch_seconds = round(time.monotonic() - fetch_started, 3)

        chain.append({
            "url": current_url,
            "status_code": response["status_code"],
            "connected_ip": response["connected_ip"],
            "resolved_ips": response["resolved_ips"],
            "fetch_seconds": fetch_seconds,
        })

        status = response["status_code"]
        location = response["headers"].get("location")

        if status in (301, 302, 303, 307, 308) and location:
            if hop >= MAX_REDIRECTS:
                final_response = response
                limit_reached = True
                break

            next_url = urljoin(current_url, location)

            try:
                next_url = _normalize_url(next_url)
            except Exception as exc:
                final_response = response
                redirect_blocked = str(exc)
                break

            current_url = next_url
            continue

        final_response = response
        break

    return {
        "original_url": start_url,
        "final_url": current_url,
        "redirect_chain": chain,
        "redirect_count": max(0, len(chain) - 1),
        "redirect_loop": redirect_loop,
        "redirect_limit_reached": limit_reached,
        "redirect_blocked": redirect_blocked,
        "cross_domain_redirect": (
            urlparse(start_url).hostname
            != urlparse(current_url).hostname
        ),
        "response": final_response,
    }


# ============================================================
# ANALYSIS HELPERS
# ============================================================

def _extract_metadata(parser):
    meta_result = {}

    for item in parser.meta:
        name = (
            item.get("name")
            or item.get("property")
            or ""
        ).strip().lower()

        content = (item.get("content") or "").strip()

        if name and content:
            meta_result[name] = content[:1000]

    return {
        "title": re.sub(r"\s+", " ", parser.title).strip()[:500],
        "meta": meta_result,
    }


def _analyze_forms(forms, page_url):
    page_host = urlparse(page_url).hostname
    output_forms = []
    findings = []

    for form in forms[:MAX_ITEMS]:
        action = form.get("action") or ""
        method = form.get("method", "get")

        resolved_action = urljoin(page_url, action) if action else page_url
        action_host = urlparse(resolved_action).hostname
        fields = form.get("fields", [])

        field_names = []

        for field in fields:
            combined = " ".join([
                str(field.get("name") or ""),
                str(field.get("id") or ""),
                str(field.get("type") or ""),
                str(field.get("autocomplete") or ""),
                str(field.get("placeholder") or ""),
            ]).lower()

            field_names.append(combined)

        detected_types = []

        for category, patterns in SENSITIVE_FIELD_PATTERNS.items():
            if any(
                re.search(pattern, name, re.IGNORECASE)
                for pattern in patterns
                for name in field_names
            ):
                detected_types.append(category)

        detected_types = _unique(detected_types)

        cross_domain_action = (
            bool(action_host)
            and action_host.lower() != (page_host or "").lower()
        )

        if cross_domain_action:
            findings.append({
                "check": "cross_domain_form_action",
                "severity": "high",
                "confidence": 0.88,
                "evidence": (
                    f"Form action host {action_host} differs "
                    f"from page host {page_host}"
                ),
            })

        if "password" in detected_types and cross_domain_action:
            findings.append({
                "check": "credential_form_external_submission",
                "severity": "high",
                "confidence": 0.94,
                "evidence": (
                    "Password-related fields submit to another hostname"
                ),
            })

        output_forms.append({
            "action": resolved_action[:2000],
            "method": method,
            "field_count": len(fields),
            "fields": fields[:50],
            "sensitive_data_types": detected_types,
            "cross_domain_action": cross_domain_action,
        })

    return {
        "form_count": len(forms),
        "forms": output_forms,
        "findings": findings,
    }


def _analyze_scripts(scripts, page_url):
    page_host = urlparse(page_url).hostname
    external_scripts = []
    inline_analysis = []
    suspicious_indicators = []

    for script in scripts[:MAX_ITEMS]:
        src = script.get("src")

        if src:
            resolved = urljoin(page_url, src)
            script_host = urlparse(resolved).hostname

            external_scripts.append({
                "url": resolved[:2000],
                "host": script_host,
                "cross_domain": (
                    bool(script_host)
                    and script_host.lower() != (page_host or "").lower()
                ),
                "type": script.get("type"),
            })

        else:
            code = script.get("inline_content", "")[:50000]
            matched = []

            for category, patterns in SUSPICIOUS_JS_PATTERNS.items():
                if any(
                    re.search(pattern, code, re.IGNORECASE)
                    for pattern in patterns
                ):
                    matched.append(category)

            matched = _unique(matched)

            if matched:
                inline_analysis.append({"indicators": matched})
                suspicious_indicators.extend(matched)

    external_hosts = _unique([
        item["host"]
        for item in external_scripts
        if item.get("host")
    ])

    return {
        "script_count": len(scripts),
        "external_script_count": len(external_scripts),
        "external_scripts": external_scripts[:MAX_ITEMS],
        "external_script_hosts": external_hosts[:MAX_ITEMS],
        "inline_script_analysis": inline_analysis[:MAX_ITEMS],
        "indicators": _unique(suspicious_indicators),
    }


def _analyze_iframes(iframes, page_url):
    page_host = urlparse(page_url).hostname
    output = []

    for iframe in iframes[:MAX_ITEMS]:
        src = iframe.get("src") or ""
        resolved = urljoin(page_url, src) if src else ""
        iframe_host = urlparse(resolved).hostname if resolved else None

        output.append({
            "src": resolved[:2000],
            "host": iframe_host,
            "cross_domain": (
                bool(iframe_host)
                and iframe_host.lower() != (page_host or "").lower()
            ),
            "hidden": iframe.get("hidden", False),
            "title": iframe.get("title"),
        })

    return {
        "iframe_count": len(iframes),
        "iframes": output,
        "hidden_iframe_count": sum(
            1 for item in output if item["hidden"]
        ),
        "cross_domain_iframe_count": sum(
            1 for item in output if item["cross_domain"]
        ),
    }


def _analyze_security_headers(headers):
    checks = {
        "content_security_policy": "content-security-policy",
        "strict_transport_security": "strict-transport-security",
        "x_frame_options": "x-frame-options",
        "x_content_type_options": "x-content-type-options",
        "referrer_policy": "referrer-policy",
        "permissions_policy": "permissions-policy",
    }

    present = {}
    missing = []

    for key, header_name in checks.items():
        value = headers.get(header_name)

        if value:
            present[key] = value[:1000]
        else:
            missing.append(key)

    return {
        "present": present,
        "missing": missing,
        "security_header_count": len(present),
        "missing_header_count": len(missing),
        "note": (
            "Missing security headers are configuration weaknesses, "
            "not proof of malicious activity."
        ),
    }


def _analyze_cookies(headers):
    set_cookie = headers.get("set-cookie")

    if not set_cookie:
        return {"observed": False, "cookies": []}

    cookie_parts = set_cookie.split(",")
    cookies = []

    for part in cookie_parts[:20]:
        lowered = part.lower()

        cookies.append({
            "secure": bool(re.search(r";\s*secure(?:;|$)", lowered)),
            "httponly": bool(re.search(r";\s*httponly(?:;|$)", lowered)),
            "samesite": bool(re.search(r";\s*samesite=", lowered)),
        })

    return {
        "observed": True,
        "cookies": cookies,
        "note": "Cookie parsing is best-effort.",
    }


def _analyze_content(parser, page_url):
    visible_text = " ".join(parser.text_parts)
    visible_text = re.sub(r"\s+", " ", visible_text).strip()
    visible_text = visible_text[:MAX_TEXT_LENGTH]

    matches = {}

    for category, patterns in SUSPICIOUS_CONTENT_PATTERNS.items():
        category_matches = []

        for pattern in patterns:
            for match in re.finditer(
                pattern, visible_text, re.IGNORECASE
            ):
                category_matches.append(match.group(0)[:200])

        if category_matches:
            matches[category] = _unique(category_matches)[:20]

    download_indicators = []

    for link in parser.links[:MAX_ITEMS]:
        href = link.get("href") or ""

        if re.search(
            r"\.(exe|msi|apk|zip|rar|7z|scr|bat|cmd|ps1|dmg)(?:[?#]|$)",
            href,
            re.IGNORECASE,
        ):
            download_indicators.append({
                "url": urljoin(page_url, href)[:2000],
                "extension": (
                    href.split("?")[0]
                    .split("#")[0]
                    .rsplit(".", 1)[-1]
                    .lower()
                ),
            })

    return {
        "visible_text_length": len(visible_text),
        "visible_text_preview": visible_text[:3000],
        "suspicious_content_matches": matches,
        "suspicious_content_categories": list(matches.keys()),
        "download_indicators": download_indicators[:50],
    }


def _analyze_identity(metadata, content, page_url):
    hostname = (urlparse(page_url).hostname or "").lower()
    title = metadata.get("title", "")
    meta = metadata.get("meta", {})

    identity_text = " ".join([
        title,
        meta.get("description", ""),
        meta.get("og:site_name", ""),
        meta.get("application-name", ""),
    ]).strip()

    indicators = []

    if identity_text and not hostname:
        indicators.append({
            "check": "identity_domain_missing",
            "severity": "low",
            "evidence": "Identity text exists but hostname is missing",
        })

    return {
        "hostname": hostname,
        "page_identity_text": identity_text[:2000],
        "indicators": indicators,
        "note": (
            "Brand impersonation requires independent brand/domain "
            "intelligence and is not conclusively established here."
        ),
    }


# ============================================================
# MAIN ENTRY POINT
# ============================================================

def inspect_website(url: str, enabled: bool = True) -> Dict[str, Any]:
    """Website evidence inspection. Does not calculate risk score."""

    start_time = time.monotonic()

    if not enabled:
        return {
            "enabled": False,
            "success": False,
            "status": "disabled",
            "input_url": url,
            "error": None,
        }

    base_result = {
        "enabled": True,
        "success": False,
        "input_url": url,
        "inspected_url": None,
        "inspection_timestamp": time.time(),
        "status": "pending",
        "error": None,
    }

    try:
        normalized_url = _normalize_url(url)
        redirect_result = _inspect_redirects(normalized_url)
        response = redirect_result.get("response")

        if not response:
            raise RuntimeError("No HTTP response received")

        body = response.get("body", b"")
        content_type = response.get("content_type", "")

        is_html = (
            "text/html" in content_type
            or "application/xhtml+xml" in content_type
        )

        parser = WebsiteHTMLParser()

        if is_html and body:
            encoding = "utf-8"

            charset_match = re.search(
                r"charset\s*=\s*['\"]?([a-zA-Z0-9\-_]+)",
                content_type,
                re.IGNORECASE,
            )

            if charset_match:
                encoding = charset_match.group(1)

            try:
                html_text = body.decode(encoding, errors="replace")
            except LookupError:
                html_text = body.decode("utf-8", errors="replace")

            parser.feed(html_text)

        final_url = redirect_result.get("final_url") or normalized_url

        metadata = _extract_metadata(parser)
        content_analysis = _analyze_content(parser, final_url)
        form_analysis = _analyze_forms(parser.forms, final_url)
        script_analysis = _analyze_scripts(parser.scripts, final_url)
        iframe_analysis = _analyze_iframes(parser.iframes, final_url)
        security_analysis = _analyze_security_headers(response.get("headers", {}))
        cookie_analysis = _analyze_cookies(response.get("headers", {}))
        identity_analysis = _analyze_identity(metadata, content_analysis, final_url)

        evidence = []

        evidence.extend(form_analysis.get("findings", []))

        for category in content_analysis.get("suspicious_content_categories", []):
            evidence.append({
                "check": f"suspicious_content_{category}",
                "severity": "informational",
                "confidence": 0.60,
                "evidence": f"Matched suspicious content category: {category}",
            })

        for indicator in script_analysis.get("indicators", []):
            evidence.append({
                "check": f"javascript_indicator_{indicator}",
                "severity": "informational",
                "confidence": 0.55,
                "evidence": f"JavaScript pattern detected: {indicator}",
            })

        if iframe_analysis.get("hidden_iframe_count", 0) > 0:
            evidence.append({
                "check": "hidden_iframe",
                "severity": "medium",
                "confidence": 0.65,
                "evidence": "One or more hidden iframe elements detected",
            })

        if redirect_result.get("redirect_loop"):
            evidence.append({
                "check": "redirect_loop",
                "severity": "medium",
                "confidence": 0.90,
                "evidence": "A redirect loop was detected",
            })

        if redirect_result.get("cross_domain_redirect"):
            evidence.append({
                "check": "cross_domain_redirect",
                "severity": "informational",
                "confidence": 0.65,
                "evidence": "Website redirected to a different hostname",
            })

        result = {
            **base_result,
            "success": True,
            "status": "completed",
            "inspected_url": final_url,
            "http": {
                "status_code": response.get("status_code"),
                "reason": response.get("reason"),
                "content_type": content_type,
                "headers": response.get("headers"),
                "connected_ip": response.get("connected_ip"),
                "resolved_ips": response.get("resolved_ips"),
                "response_truncated": response.get("truncated"),
            },
            "redirects": {
                key: value
                for key, value in redirect_result.items()
                if key != "response"
            },
            "is_html": is_html,
            "metadata": metadata,
            "content_analysis": content_analysis,
            "forms": form_analysis,
            "scripts": script_analysis,
            "iframes": iframe_analysis,
            "security_headers": security_analysis,
            "cookies": cookie_analysis,
            "identity": identity_analysis,
            "evidence": evidence,
            "inspection_summary": {
                "forms_detected": form_analysis["form_count"],
                "password_forms": sum(
                    1 for form in form_analysis["forms"]
                    if "password" in form["sensitive_data_types"]
                ),
                "otp_forms": sum(
                    1 for form in form_analysis["forms"]
                    if "otp" in form["sensitive_data_types"]
                ),
                "external_scripts": script_analysis["external_script_count"],
                "iframes": iframe_analysis["iframe_count"],
                "hidden_iframes": iframe_analysis["hidden_iframe_count"],
                "suspicious_content_categories": (
                    content_analysis["suspicious_content_categories"]
                ),
                "download_indicators": len(
                    content_analysis["download_indicators"]
                ),
                "evidence_count": len(evidence),
            },
            "execution_time_seconds": round(
                time.monotonic() - start_time, 3
            ),
            "note": (
                "Web inspection evidence only. Final risk scoring must "
                "be performed by TRACEON AI's central intelligence engine."
            ),
        }

        return result

    except Exception as exc:
        return {
            **base_result,
            "success": False,
            "status": "failed",
            "error": {
                "type": type(exc).__name__,
                "message": str(exc)[:500],
            },
            "execution_time_seconds": round(
                time.monotonic() - start_time, 3
            ),
        }


# ============================================================
# LOCAL TEST
# ============================================================

if __name__ == "__main__":
    test_url = "https://example.com"

    result = inspect_website(test_url)

    print(json.dumps(
        result,
        indent=2,
        ensure_ascii=False,
        default=str,
    ))
