"""
TRACEON AI - Infrastructure Intelligence Engine
==============================================

Capabilities:
- IPv4 / IPv6 intelligence
- Hostname structure analysis
- Sensitive hostname keyword analysis
- Port intelligence
- DNS A, AAAA, MX, NS, TXT, CNAME
- RDAP domain registration intelligence
- Domain age analysis
- Nameserver intelligence
- Hosting / CDN hints
- Proxy-related heuristic indicators
- TLS certificate intelligence
- Timeout and failure tracking
- Evidence and finding deduplication
- Confidence-based infrastructure signals
- Batch analysis

Network checks are optional.
Network failures and unavailable data are NOT malicious verdicts.

Optional dependency:
    pip install dnspython

Existing public functions are preserved for compatibility.
"""

import re
import socket
import ipaddress
import ssl
import json
import urllib.request
import urllib.error
import datetime
import time

from urllib.parse import urlparse, quote
from typing import Any, Dict, List, Optional


# =========================================================
# CONFIGURATION
# =========================================================

MAX_URL_LENGTH = 4096
MAX_HOSTNAME_LENGTH = 253
NETWORK_TIMEOUT = 4.0
RDAP_TIMEOUT = 5.0
TLS_TIMEOUT = 4.0

COMMON_WEB_PORTS = {80, 443, 8080, 8443}

SUSPICIOUS_PORTS = {
    21, 22, 23, 25, 110, 135, 139, 445,
    1433, 3306, 3389, 4444, 5432, 5900,
    6379, 8081, 9000, 9001, 9090, 10000
}

MAX_SUBDOMAIN_LABELS = 5

SUSPICIOUS_HOST_KEYWORDS = {
    "login", "verify", "secure", "account",
    "update", "auth", "wallet",
    "payment", "support", "signin", "confirm"
}

HOST_LABEL_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE
)

HOSTING_HINTS = {
    "cloudflare": [
        "cloudflare", "cloudflare.com"
    ],
    "aws": [
        "amazonaws", "awsdns"
    ],
    "google_cloud": [
        "google", "googleusercontent", "goog"
    ],
    "azure": [
        "azure", "azure-dns"
    ],
    "digitalocean": [
        "digitalocean"
    ],
    "vercel": [
        "vercel"
    ],
    "netlify": [
        "netlify"
    ],
    "github_pages": [
        "github.io", "github"
    ],
    "fastly": [
        "fastly"
    ],
    "akamai": [
        "akamai"
    ],
    "ovh": [
        "ovh"
    ],
    "hosting": [
        "hosting", "server", "cloud"
    ]
}

PROXY_KEYWORDS = {
    "proxy", "vpn", "tor", "relay", "tunnel", "anonym"
}


# =========================================================
# COMMON HELPERS
# =========================================================

def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def _safe_datetime(value):
    if not value:
        return None

    try:
        value = value.replace("Z", "+00:00")
        parsed = datetime.datetime.fromisoformat(value)

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)

        return parsed
    except (ValueError, TypeError, AttributeError):
        return None


def _dedupe_list(items):
    result = []
    seen = set()

    for item in items:
        try:
            key = json.dumps(item, sort_keys=True, default=str)
        except Exception:
            key = str(item)

        if key not in seen:
            seen.add(key)
            result.append(item)

    return result


def _make_finding(
    finding_type,
    severity,
    description,
    module,
    confidence=None
):
    finding = {
        "type": finding_type,
        "severity": severity,
        "description": description,
        "module": module
    }

    if confidence is not None:
        finding["confidence"] = confidence

    return finding


def _make_evidence(indicator, source, details=None):
    item = {
        "indicator": indicator,
        "source": source
    }

    if details is not None:
        item["details"] = details

    return item


def normalize_url(url: str) -> str:
    if not isinstance(url, str):
        return ""

    url = url.strip()

    if not url:
        return ""

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):
        url = "https://" + url

    return url


def extract_hostname(url: str) -> str:
    try:
        return (
            urlparse(url).hostname or ""
        ).lower().rstrip(".")
    except Exception:
        return ""


def get_ip_object(value: str):
    try:
        return ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None


def classify_ip(ip_obj) -> str:
    if ip_obj is None:
        return "NOT_AN_IP"

    if ip_obj.is_loopback:
        return "LOOPBACK"

    if ip_obj.is_link_local:
        return "LINK_LOCAL"

    if ip_obj.is_multicast:
        return "MULTICAST"

    if ip_obj.is_private:
        return "PRIVATE"

    if ip_obj.is_reserved:
        return "RESERVED"

    if ip_obj.is_unspecified:
        return "UNSPECIFIED"

    if ip_obj.is_global:
        return "PUBLIC"

    return "OTHER"


def get_hostname_labels(hostname: str) -> List[str]:
    if not hostname:
        return []

    return hostname.split(".")


def safe_get_port(parsed) -> Optional[int]:
    try:
        return parsed.port
    except (ValueError, AttributeError):
        return None


def _is_valid_hostname(hostname):
    if not hostname:
        return False

    if len(hostname) > MAX_HOSTNAME_LENGTH:
        return False

    labels = hostname.split(".")

    if len(labels) < 2:
        return False

    return all(
        len(label) <= 63
        and HOST_LABEL_PATTERN.fullmatch(label)
        for label in labels
    )


def _get_root_domain(hostname):
    """
    Basic root-domain extraction.

    Note:
    This does not use a Public Suffix List. Domains such as
    example.co.uk may require PSL-aware handling.
    """
    if not hostname:
        return ""

    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass

    labels = hostname.split(".")

    if len(labels) >= 2:
        return ".".join(labels[-2:])

    return hostname


def _resolve_addresses(hostname, timeout=NETWORK_TIMEOUT):
    """
    Resolve hostname addresses with a controlled timeout.

    This function only performs DNS resolution. It does not make
    HTTP requests or access the resolved website.
    """
    addresses = set()
    errors = []

    if not hostname:
        return {
            "success": False,
            "addresses": [],
            "errors": ["Empty hostname"]
        }

    if get_ip_object(hostname):
        return {
            "success": True,
            "addresses": [hostname],
            "errors": []
        }

    old_timeout = socket.getdefaulttimeout()

    try:
        socket.setdefaulttimeout(timeout)

        results = socket.getaddrinfo(
            hostname,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        for result in results:
            address = result[4][0]

            try:
                parsed_ip = ipaddress.ip_address(address)
                addresses.add(str(parsed_ip))
            except ValueError:
                continue

    except socket.gaierror as exc:
        errors.append(f"DNS resolution error: {exc}")

    except socket.timeout:
        errors.append("DNS lookup timeout")

    except OSError as exc:
        errors.append(f"DNS system error: {exc}")

    finally:
        socket.setdefaulttimeout(old_timeout)

    sorted_addresses = sorted(
        addresses,
        key=lambda value: (
            ipaddress.ip_address(value).version,
            value
        )
    )

    return {
        "success": bool(sorted_addresses),
        "addresses": sorted_addresses,
        "errors": errors
    }


# =========================================================
# IP INFRASTRUCTURE INTELLIGENCE
# =========================================================

def analyze_ip_infrastructure(hostname: str) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    ip_obj = get_ip_object(hostname)

    if ip_obj is None:
        return {
            "is_ip_address": False,
            "ip_version": None,
            "ip_classification": None,
            "is_global": None,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence
        }

    classification = classify_ip(ip_obj)

    evidence.append({
        "indicator": "direct_ip_address",
        "ip_address": str(ip_obj),
        "ip_version": ip_obj.version,
        "classification": classification
    })

    indicators.append("direct_ip_address")

    findings.append(_make_finding(
        "IP_BASED_HOST",
        "LOW",
        "URL uses a direct IP address instead of a domain name",
        "ip_intelligence",
        0.80
    ))

    if classification != "PUBLIC":

        indicators.append("non_public_ip")

        findings.append(_make_finding(
            "NON_PUBLIC_IP",
            "MEDIUM",
            "IP address is classified as non-public or special-purpose",
            "ip_intelligence",
            0.95
        ))

        evidence.append({
            "indicator": "non_public_ip",
            "ip_address": str(ip_obj),
            "classification": classification
        })

    return {
        "is_ip_address": True,
        "ip_version": ip_obj.version,
        "ip_classification": classification,
        "is_global": ip_obj.is_global,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# =========================================================
# HOSTNAME STRUCTURE ANALYSIS
# =========================================================

def analyze_hostname_structure(hostname: str) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    if not hostname:
        return {
            "hostname_valid": False,
            "label_count": 0,
            "subdomain_count": 0,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence
        }

    ip_obj = get_ip_object(hostname)

    if ip_obj is not None:
        return {
            "hostname_valid": True,
            "label_count": 1,
            "subdomain_count": 0,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence
        }

    labels = get_hostname_labels(hostname)

    hostname_valid = _is_valid_hostname(hostname)

    if not hostname_valid:

        indicators.append("abnormal_hostname_structure")

        findings.append(_make_finding(
            "ABNORMAL_HOSTNAME_STRUCTURE",
            "MEDIUM",
            "Hostname has an abnormal or invalid label structure",
            "hostname_structure",
            0.90
        ))

        evidence.append({
            "indicator": "abnormal_hostname_structure",
            "hostname": hostname
        })

    subdomain_count = max(0, len(labels) - 2)

    if subdomain_count >= MAX_SUBDOMAIN_LABELS:

        indicators.append("excessive_subdomains")

        findings.append(_make_finding(
            "EXCESSIVE_SUBDOMAINS",
            "LOW",
            "Hostname contains an unusually large subdomain chain",
            "hostname_structure",
            0.65
        ))

        evidence.append({
            "indicator": "excessive_subdomains",
            "subdomain_count": subdomain_count,
            "labels": labels
        })

    if len(hostname) >= 100:

        indicators.append("very_long_hostname")

        findings.append(_make_finding(
            "VERY_LONG_HOSTNAME",
            "LOW",
            "Hostname is unusually long",
            "hostname_structure",
            0.65
        ))

        evidence.append({
            "indicator": "very_long_hostname",
            "hostname_length": len(hostname)
        })

    return {
        "hostname_valid": hostname_valid,
        "label_count": len(labels),
        "subdomain_count": subdomain_count,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# =========================================================
# HOSTNAME KEYWORD ANALYSIS
# =========================================================

def analyze_hostname_keywords(hostname: str) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    if not hostname:
        return {
            "matched_keywords": [],
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence
        }

    labels = get_hostname_labels(hostname)

    matched = sorted({
        keyword
        for label in labels
        for keyword in SUSPICIOUS_HOST_KEYWORDS
        if label == keyword
    })

    if matched:

        indicators.append("sensitive_hostname_keywords")

        findings.append(_make_finding(
            "SENSITIVE_HOSTNAME_KEYWORDS",
            "LOW",
            "Hostname contains account, security, or payment-related keywords",
            "hostname_keywords",
            0.50
        ))

        evidence.append({
            "indicator": "sensitive_hostname_keywords",
            "matched_keywords": matched
        })

    return {
        "matched_keywords": matched,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# =========================================================
# PORT INTELLIGENCE
# =========================================================

def analyze_infrastructure_port(parsed) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    port = safe_get_port(parsed)

    if port is None:
        return {
            "port": None,
            "is_standard_web_port": True,
            "indicators": indicators,
            "findings": findings,
            "evidence": evidence
        }

    is_standard = port in COMMON_WEB_PORTS

    if not is_standard:

        indicators.append("non_standard_port")

        findings.append(_make_finding(
            "NON_STANDARD_PORT",
            "LOW",
            "URL uses a non-standard web port",
            "port_intelligence",
            0.60
        ))

        evidence.append({
            "indicator": "non_standard_port",
            "port": port
        })

    if port in SUSPICIOUS_PORTS:

        indicators.append("sensitive_service_port")

        findings.append(_make_finding(
            "SENSITIVE_SERVICE_PORT",
            "MEDIUM",
            "Port is commonly associated with an alternate or sensitive network service",
            "port_intelligence",
            0.65
        ))

        evidence.append({
            "indicator": "sensitive_service_port",
            "port": port
        })

    return {
        "port": port,
        "is_standard_web_port": is_standard,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# =========================================================
# DNS INTELLIGENCE
# =========================================================

def analyze_dns_resolution(
    hostname: str,
    enabled: bool = False
) -> Dict[str, Any]:

    if not enabled:
        return {
            "enabled": False,
            "resolved": None,
            "addresses": [],
            "records": {},
            "record_status": {},
            "error": None,
            "note": "DNS lookup disabled"
        }

    if not hostname or get_ip_object(hostname) is not None:
        return {
            "enabled": True,
            "resolved": False,
            "addresses": [],
            "records": {},
            "record_status": {},
            "error": "DNS lookup not applicable"
        }

    # Fallback resolution using standard library.
    fallback = _resolve_addresses(hostname)

    records = {
        "A": [],
        "AAAA": [],
        "MX": [],
        "NS": [],
        "TXT": [],
        "CNAME": []
    }

    record_status = {}
    errors = list(fallback["errors"])

    records["A"] = [
        ip for ip in fallback["addresses"]
        if ipaddress.ip_address(ip).version == 4
    ]

    records["AAAA"] = [
        ip for ip in fallback["addresses"]
        if ipaddress.ip_address(ip).version == 6
    ]

    record_status["A"] = (
        "resolved" if records["A"] else "not_found_or_unavailable"
    )

    record_status["AAAA"] = (
        "resolved" if records["AAAA"] else "not_found_or_unavailable"
    )

    # Optional richer DNS record collection using dnspython.
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.timeout = min(NETWORK_TIMEOUT, 2.0)
        resolver.lifetime = min(NETWORK_TIMEOUT, 4.0)
        

        dns_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]

        for record_type in dns_types:
            try:
                answers = resolver.resolve(
                    hostname,
                    record_type,
                    raise_on_no_answer=False
                )

                values = []

                if answers.rrset:
                    for answer in answers:
                        values.append(str(answer).strip())

                records[record_type] = _dedupe_list(values)

                record_status[record_type] = (
                    "resolved" if values else "no_answer"
                )

            except dns.resolver.NXDOMAIN:
                record_status[record_type] = "nxdomain"

            except dns.resolver.NoAnswer:
                record_status[record_type] = "no_answer"

            except dns.resolver.NoNameservers:
                record_status[record_type] = "no_nameservers"

            except dns.resolver.Timeout:
                record_status[record_type] = "timeout"

            except Exception as exc:
                record_status[record_type] = "error"
                errors.append(
                    f"{record_type}: {type(exc).__name__}"
                )

        dns_library = "dnspython"

    except ImportError:
        dns_library = "stdlib_fallback"

        for record_type in ["MX", "NS", "TXT", "CNAME"]:
            record_status[record_type] = "unavailable_dependency"

    addresses = _dedupe_list(
        records["A"] + records["AAAA"]
    )

    return {
        "enabled": True,
        "resolved": bool(addresses),
        "addresses": addresses,
        "records": records,
        "record_status": record_status,
        "dns_library": dns_library,
        "error": errors or None
    }


# =========================================================
# IP ADDRESS INTELLIGENCE - RESOLVED IPs
# =========================================================

def analyze_resolved_ip_addresses(addresses: List[str]) -> Dict[str, Any]:

    analyzed = []
    indicators = []
    findings = []
    evidence = []

    for address in addresses or []:
        ip_obj = get_ip_object(address)

        if ip_obj is None:
            continue

        classification = classify_ip(ip_obj)

        item = {
            "ip_address": str(ip_obj),
            "ip_version": ip_obj.version,
            "classification": classification,
            "is_global": ip_obj.is_global
        }

        analyzed.append(item)

        if classification == "PUBLIC":
            indicators.append("public_resolved_ip")
        else:
            indicators.append("non_public_resolved_ip")

            findings.append(_make_finding(
                "NON_PUBLIC_RESOLVED_IP",
                "MEDIUM",
                "DNS returned a non-public or special-purpose IP address",
                "resolved_ip_intelligence",
                0.95
            ))

        evidence.append({
            "indicator": "resolved_ip",
            "source": "dns",
            "details": item
        })

    return {
        "addresses": analyzed,
        "indicators": _dedupe_list(indicators),
        "findings": _dedupe_list(findings),
        "evidence": evidence
    }


# =========================================================
# RDAP DOMAIN INTELLIGENCE
# =========================================================

def analyze_domain_rdap(
    domain: str,
    enabled: bool = False
) -> Dict[str, Any]:

    result = {
        "enabled": enabled,
        "status": "disabled" if not enabled else "pending",
        "domain": domain,
        "creation_date": None,
        "expiration_date": None,
        "last_updated": None,
        "domain_age_days": None,
        "registrar": None,
        "registry": None,
        "nameservers": [],
        "events": [],
        "error": None,
        "indicators": [],
        "findings": [],
        "evidence": []
    }

    if not enabled:
        return result

    if not domain or get_ip_object(domain):
        result["status"] = "not_applicable"
        result["error"] = "RDAP lookup not applicable"
        return result

    try:
        request_url = (
            "https://rdap.org/domain/"
            + quote(domain, safe=".-")
        )

        request = urllib.request.Request(
            request_url,
            headers={
                "User-Agent": "TRACEON-AI-Infrastructure-Analyzer/1.0",
                "Accept": "application/rdap+json, application/json"
            }
        )

        with urllib.request.urlopen(
            request,
            timeout=RDAP_TIMEOUT
        ) as response:

            data = json.loads(
                response.read(1024 * 1024).decode(
                    "utf-8",
                    errors="replace"
                )
            )

        result["status"] = "success"

        events = data.get("events", [])

        for event in events:
            event_action = event.get("eventAction")
            event_date = event.get("eventDate")

            if event_action and event_date:
                result["events"].append({
                    "action": event_action,
                    "date": event_date
                })

                normalized_action = event_action.lower()

                if normalized_action in {
                    "registration", "registered", "registration date"
                }:
                    result["creation_date"] = event_date

                elif normalized_action in {
                    "expiration", "expiry", "expiration date"
                }:
                    result["expiration_date"] = event_date

                elif normalized_action in {
                    "last changed", "last update", "updated"
                }:
                    result["last_updated"] = event_date

        # Some RDAP providers use different event labels.
        if not result["creation_date"]:
            for event in events:
                if "registration" in (
                    event.get("eventAction", "").lower()
                ):
                    result["creation_date"] = event.get("eventDate")
                    break

        creation = _safe_datetime(result["creation_date"])

        if creation:
            result["domain_age_days"] = max(
                0,
                (_utc_now() - creation).days
            )

            result["evidence"].append({
                "indicator": "domain_creation_date",
                "source": "rdap",
                "details": {
                    "creation_date": result["creation_date"],
                    "domain_age_days": result["domain_age_days"]
                }
            })

            age = result["domain_age_days"]

            if age <= 30:
                result["indicators"].append(
                    "very_new_domain"
                )

                result["findings"].append(_make_finding(
                    "VERY_NEW_DOMAIN",
                    "MEDIUM",
                    "Domain registration age is 30 days or less",
                    "rdap_intelligence",
                    0.85
                ))

            elif age <= 90:
                result["indicators"].append(
                    "recently_registered_domain"
                )

                result["findings"].append(_make_finding(
                    "RECENTLY_REGISTERED_DOMAIN",
                    "LOW",
                    "Domain was registered relatively recently",
                    "rdap_intelligence",
                    0.70
                ))

        # Registrar extraction
        entities = data.get("entities", [])

        for entity in entities:
            roles = entity.get("roles", [])

            if "registrar" in roles:
                vcard = entity.get("vcardArray", [])

                if len(vcard) > 1:
                    for entry in vcard[1]:
                        if (
                            isinstance(entry, list)
                            and len(entry) >= 4
                            and entry[0] == "fn"
                        ):
                            result["registrar"] = entry[3]
                            break

                if not result["registrar"]:
                    result["registrar"] = entity.get(
                        "handle"
                    )

        result["registry"] = data.get("handle")

        # Nameservers
        for nameserver in data.get("nameservers", []):
            name = nameserver.get("ldhName")

            if name:
                result["nameservers"].append(name.lower())

        result["nameservers"] = _dedupe_list(
            result["nameservers"]
        )

        result["evidence"].append({
            "indicator": "rdap_domain_data",
            "source": "rdap",
            "details": {
                "registrar": result["registrar"],
                "nameservers": result["nameservers"]
            }
        })

    except urllib.error.HTTPError as exc:
        result["status"] = "http_error"
        result["error"] = f"RDAP HTTP {exc.code}"

    except urllib.error.URLError as exc:
        result["status"] = "network_error"
        result["error"] = str(exc.reason)

    except TimeoutError:
        result["status"] = "timeout"
        result["error"] = "RDAP request timed out"

    except socket.timeout:
        result["status"] = "timeout"
        result["error"] = "RDAP request timed out"

    except Exception as exc:
        result["status"] = "error"
        result["error"] = type(exc).__name__

    return result


# =========================================================
# NAMESERVER INTELLIGENCE
# =========================================================

def analyze_nameservers(nameservers: List[str]) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    nameservers = [
        ns.lower().rstrip(".")
        for ns in (nameservers or [])
        if isinstance(ns, str) and ns.strip()
    ]

    nameservers = _dedupe_list(nameservers)

    provider_hints = []

    for ns in nameservers:
        for provider, patterns in HOSTING_HINTS.items():
            if any(pattern in ns for pattern in patterns):
                provider_hints.append(provider)

    provider_hints = _dedupe_list(provider_hints)

    if len(nameservers) == 1:
        indicators.append("single_nameserver")

        findings.append(_make_finding(
            "SINGLE_NAMESERVER",
            "LOW",
            "Domain has only one nameserver returned in the available data",
            "nameserver_intelligence",
            0.50
        ))

    if nameservers:
        evidence.append({
            "indicator": "nameserver_data",
            "source": "dns_or_rdap",
            "details": {
                "nameservers": nameservers,
                "count": len(nameservers),
                "provider_hints": provider_hints
            }
        })

    if provider_hints:
        indicators.append("nameserver_provider_hint")

    return {
        "nameservers": nameservers,
        "nameserver_count": len(nameservers),
        "provider_hints": provider_hints,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# =========================================================
# HOSTING / CDN INTELLIGENCE
# =========================================================

def analyze_hosting_intelligence(
    hostname: str,
    addresses: List[str],
    nameservers: List[str]
) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    combined_values = [
        hostname.lower()
    ]

    combined_values.extend(
        address.lower() for address in (addresses or [])
    )

    combined_values.extend(
        ns.lower() for ns in (nameservers or [])
    )

    provider_hints = []

    for provider, patterns in HOSTING_HINTS.items():
        if any(
            pattern in value
            for pattern in patterns
            for value in combined_values
        ):
            provider_hints.append(provider)

    provider_hints = _dedupe_list(provider_hints)

    if provider_hints:
        indicators.append("hosting_provider_hint")

        evidence.append({
            "indicator": "hosting_provider_hint",
            "source": "hostname_dns_nameserver",
            "details": {
                "providers": provider_hints
            }
        })

    cdn_providers = {
        "cloudflare", "fastly", "akamai"
    }

    detected_cdns = [
        provider
        for provider in provider_hints
        if provider in cdn_providers
    ]

    if detected_cdns:
        indicators.append("cdn_hint")

        evidence.append({
            "indicator": "cdn_hint",
            "source": "hostname_dns_nameserver",
            "details": {
                "cdn_providers": detected_cdns
            }
        })

    # These are infrastructure observations, not trust verdicts.
    return {
        "provider_hints": provider_hints,
        "cdn_hints": detected_cdns,
        "hosting_detected": bool(provider_hints),
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence
    }


# =========================================================
# PROXY / VPN-RELATED HEURISTIC INTELLIGENCE
# =========================================================

def analyze_proxy_indicators(
    hostname: str,
    addresses: List[str]
) -> Dict[str, Any]:

    indicators = []
    findings = []
    evidence = []

    hostname_matches = sorted({
        keyword
        for keyword in PROXY_KEYWORDS
        if keyword in (hostname or "").lower()
    })

    if hostname_matches:
        indicators.append("proxy_related_hostname_hint")

        evidence.append({
            "indicator": "proxy_related_hostname_hint",
            "source": "hostname",
            "details": {
                "matched_keywords": hostname_matches
            }
        })

        findings.append(_make_finding(
            "PROXY_RELATED_HOSTNAME",
            "INFO",
            "Hostname contains proxy, VPN, relay, or tunnel-related terminology",
            "proxy_intelligence",
            0.35
        ))

    private_addresses = []

    for address in addresses or []:
        ip_obj = get_ip_object(address)

        if ip_obj and not ip_obj.is_global:
            private_addresses.append({
                "ip": address,
                "classification": classify_ip(ip_obj)
            })

    if private_addresses:
        indicators.append("non_global_resolved_address")

        evidence.append({
            "indicator": "non_global_resolved_address",
            "source": "dns",
            "details": private_addresses
        })

    return {
        "hostname_keyword_hints": hostname_matches,
        "non_global_addresses": private_addresses,
        "indicators": indicators,
        "findings": findings,
        "evidence": evidence,
        "note": (
            "Proxy or VPN use cannot be reliably confirmed from "
            "hostname or DNS data alone."
        )
    }


# =========================================================
# TLS CERTIFICATE INTELLIGENCE
# =========================================================

def analyze_tls_certificate(
    hostname: str,
    port: int = 443,
    enabled: bool = False
) -> Dict[str, Any]:

    result = {
        "enabled": enabled,
        "status": "disabled" if not enabled else "pending",
        "hostname": hostname,
        "port": port,
        "certificate_present": None,
        "certificate_valid": None,
        "issuer": None,
        "subject": None,
        "not_before": None,
        "not_after": None,
        "days_until_expiry": None,
        "san": [],
        "hostname_match": None,
        "self_signed_hint": None,
        "error": None,
        "indicators": [],
        "findings": [],
        "evidence": []
    }

    if not enabled:
        return result

    if not hostname or get_ip_object(hostname):
        result["status"] = "not_applicable"
        result["error"] = "TLS check not applicable"
        return result

    # Safety guard: resolve first; never TLS-connect to a non-global address.
    resolved = _resolve_addresses(hostname)

    if not resolved["addresses"]:
        result["status"] = "resolution_failed"
        result["error"] = "Hostname could not be resolved for TLS check"
        return result

    unsafe_addresses = [
        address
        for address in resolved["addresses"]
        if not ipaddress.ip_address(address).is_global
    ]

    if unsafe_addresses:
        result["status"] = "blocked_non_global_address"
        result["error"] = "TLS check blocked due to non-global IP resolution"
        result["evidence"].append({
            "indicator": "tls_connection_blocked",
            "source": "dns_safety_check",
            "details": {
                "non_global_addresses": unsafe_addresses
            }
        })
        return result

    context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (hostname, port),
            timeout=TLS_TIMEOUT
        ) as raw_socket:

            with context.wrap_socket(
                raw_socket,
                server_hostname=hostname
            ) as tls_socket:

                cert = tls_socket.getpeercert()

                result["certificate_present"] = bool(cert)
                result["certificate_valid"] = True
                result["status"] = "success"

                result["issuer"] = cert.get("issuer")
                result["subject"] = cert.get("subject")
                result["not_before"] = cert.get("notBefore")
                result["not_after"] = cert.get("notAfter")

                san = cert.get("subjectAltName", [])

                result["san"] = [
                    value
                    for kind, value in san
                    if kind == "DNS"
                ]

                # Basic SAN matching
                result["hostname_match"] = (
                    hostname.lower() in [
                        value.lower()
                        for value in result["san"]
                    ]
                )

                expiry = None

                if cert.get("notAfter"):
                    expiry = ssl.cert_time_to_datetime(
                        cert["notAfter"]
                    )

                if expiry:
                    if expiry.tzinfo is None:
                        expiry = expiry.replace(
                            tzinfo=datetime.timezone.utc
                        )

                    days_left = (
                        expiry - _utc_now()
                    ).days

                    result["days_until_expiry"] = days_left

                    if days_left < 0:
                        result["certificate_valid"] = False
                        result["indicators"].append(
                            "expired_certificate"
                        )

                        result["findings"].append(_make_finding(
                            "EXPIRED_TLS_CERTIFICATE",
                            "MEDIUM",
                            "TLS certificate appears to have expired",
                            "tls_intelligence",
                                0.95
                        ))

                    elif days_left <= 14:
                        result["indicators"].append(
                            "certificate_expiring_soon"
                        )

                        result["findings"].append(_make_finding(
                            "TLS_CERTIFICATE_EXPIRING_SOON",
                            "LOW",
                            "TLS certificate is due to expire soon",
                            "tls_intelligence",
                            0.90
                        ))

                # Basic self-signed hint based on issuer/subject.
                result["self_signed_hint"] = (
                    cert.get("issuer") == cert.get("subject")
                )

                if result["self_signed_hint"]:
                    result["indicators"].append(
                        "self_signed_certificate_hint"
                    )

                    result["findings"].append(_make_finding(
                        "SELF_SIGNED_CERTIFICATE",
                        "MEDIUM",
                        "Certificate issuer and subject appear identical",
                        "tls_intelligence",
                        0.75
                    ))

                result["evidence"].append({
                    "indicator": "tls_certificate",
                    "source": "tls_handshake",
                    "details": {
                        "issuer": result["issuer"],
                        "subject": result["subject"],
                        "not_before": result["not_before"],
                        "not_after": result["not_after"],
                        "hostname_match": result["hostname_match"],
                        "days_until_expiry": result["days_until_expiry"]
                    }
                })

    except ssl.SSLCertVerificationError as exc:
        result["status"] = "certificate_verification_failed"
        result["certificate_valid"] = False
        result["error"] = str(exc)

        result["indicators"].append(
            "tls_certificate_verification_failed"
        )

        result["findings"].append(_make_finding(
            "TLS_CERTIFICATE_VERIFICATION_FAILED",
            "MEDIUM",
            "TLS certificate verification failed",
            "tls_intelligence",
            0.90
        ))

    except socket.timeout:
        result["status"] = "timeout"
        result["error"] = "TLS connection timeout"

    except ssl.SSLError as exc:
        result["status"] = "tls_error"
        result["error"] = str(exc)

    except OSError as exc:
        result["status"] = "connection_error"
        result["error"] = str(exc)

    except Exception as exc:
        result["status"] = "error"
        result["error"] = type(exc).__name__

    return result


# =========================================================
# NETWORK STATUS / RELIABILITY
# =========================================================

def summarize_network_status(modules: Dict[str, Any]) -> Dict[str, Any]:

    checks = {}
    failed = []
    successful = []
    unavailable = []

    for name, module in modules.items():
        status = module.get("status")

        if status is None:
            continue

        checks[name] = status

        if status in {
            "success", "resolved"
        }:
            successful.append(name)

        elif status in {
            "disabled", "unavailable_dependency",
            "not_applicable"
        }:
            unavailable.append(name)

        else:
            failed.append(name)

    return {
        "checks": checks,
        "successful_checks": successful,
        "failed_checks": failed,
        "unavailable_checks": unavailable,
        "network_checks_attempted": len(checks),
        "network_checks_successful": len(successful),
        "network_checks_failed": len(failed),
        "network_checks_unavailable": len(unavailable)
    }


# =========================================================
# EVIDENCE AGGREGATION / DEDUPLICATION
# =========================================================

def _collect_module_result(modules):

    indicators = []
    findings = []
    evidence = []

    for module in modules.values():
        if not isinstance(module, dict):
            continue

        indicators.extend(module.get("indicators", []))
        findings.extend(module.get("findings", []))
        evidence.extend(module.get("evidence", []))

    return (
        _dedupe_list(indicators),
        _dedupe_findings(findings),
        _dedupe_list(evidence)
    )


def _dedupe_findings(findings):

    result = []
    seen = set()

    for finding in findings or []:
        key = (
            finding.get("type"),
            finding.get("module"),
            finding.get("description")
        )

        if key in seen:
            continue

        seen.add(key)
        result.append(finding)

    return result


def _calculate_infrastructure_signal(findings):

    severity_weight = {
        "INFO": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4
    }

    if not findings:
        return {
            "level": "NONE",
            "signal_count": 0,
            "highest_severity": "INFO",
            "note": "No infrastructure risk signals detected"
        }

    highest = max(
        (
            severity_weight.get(
                item.get("severity", "INFO"), 0
            )
            for item in findings
        ),
        default=0
    )

    level_map = {
        0: "NONE",
        1: "LOW",
        2: "MEDIUM",
        3: "HIGH",
        4: "CRITICAL"
    }

    highest_level = level_map[highest]

    return {
        "level": highest_level,
        "signal_count": len(findings),
        "highest_severity": highest_level,
        "note": (
            "This is an infrastructure-only signal summary. "
            "It is not a final phishing or scam verdict."
        )
    }


# =========================================================
# MAIN INFRASTRUCTURE ANALYZER
# =========================================================

def analyze_infrastructure(
    url: str,
    dns_lookup: bool = False,
    rdap_lookup: bool = False,
    tls_check: bool = False
) -> Dict[str, Any]:

    result = {
        "success": False,
        "url": url,
        "normalized_url": None,
        "hostname": None,
        "root_domain": None,
        "infrastructure_analysis_detected": False,
        "pattern_count": 0,
        "indicators": [],
        "findings": [],
        "evidence": [],
        "modules": {},
        "dns_intelligence": {},
        "rdap_intelligence": {},
        "tls_intelligence": {},
        "network_status": {},
        "infrastructure_signal": {},
        "analysis_note": (
            "Infrastructure analysis uses observable URL, hostname, "
            "DNS, RDAP and TLS signals. Indicators alone do not "
            "prove malicious activity."
        )
    }

    if not isinstance(url, str) or not url.strip():
        result["error"] = "URL must be a non-empty string"
        return result

    if len(url) > MAX_URL_LENGTH:
        result["error"] = "URL exceeds maximum allowed length"
        return result

    normalized = normalize_url(url)

    try:
        parsed = urlparse(normalized)
        hostname = (parsed.hostname or "").lower().rstrip(".")

        if not hostname:
            result["error"] = "Unable to extract hostname"
            return result

        result["normalized_url"] = normalized
        result["hostname"] = hostname

        root_domain = _get_root_domain(hostname)
        result["root_domain"] = root_domain

        # Original modules preserved
        modules = {
            "ip_intelligence": analyze_ip_infrastructure(hostname),
            "hostname_structure": analyze_hostname_structure(hostname),
            "hostname_keywords": analyze_hostname_keywords(hostname),
            "port_intelligence": analyze_infrastructure_port(parsed)
        }

        # DNS Intelligence
        dns_result = analyze_dns_resolution(
            hostname,
            enabled=dns_lookup
        )

        result["dns_intelligence"] = dns_result

        resolved_addresses = dns_result.get(
            "addresses", []
        )

        # Resolved IP classification
        modules["resolved_ip_intelligence"] = (
            analyze_resolved_ip_addresses(
                resolved_addresses
            )
        )

        # RDAP
        rdap_result = analyze_domain_rdap(
            root_domain,
            enabled=rdap_lookup
        )

        result["rdap_intelligence"] = rdap_result

        # Nameserver intelligence
        dns_nameservers = (
            dns_result.get("records", {}).get("NS", [])
        )

        rdap_nameservers = (
            rdap_result.get("nameservers", [])
        )

        combined_nameservers = _dedupe_list(
            dns_nameservers + rdap_nameservers
        )

        modules["nameserver_intelligence"] = (
            analyze_nameservers(combined_nameservers)
        )

        # Hosting / CDN hints
        modules["hosting_intelligence"] = (
            analyze_hosting_intelligence(
                hostname,
                resolved_addresses,
                combined_nameservers
            )
        )

        # Proxy-related hints
        modules["proxy_intelligence"] = (
            analyze_proxy_indicators(
                hostname,
                resolved_addresses
            )
        )

        # TLS
        tls_result = analyze_tls_certificate(
            hostname,
            port=443,
            enabled=tls_check
        )

        result["tls_intelligence"] = tls_result

        # Network status
        network_modules = {
            "dns": dns_result,
            "rdap": rdap_result,
            "tls": tls_result
        }

        result["network_status"] = summarize_network_status(
            network_modules
        )

        result["modules"] = modules
        result["success"] = True

        all_indicators, all_findings, all_evidence = (
            _collect_module_result(modules)
        )

        # Add network intelligence findings/evidence.
        all_indicators.extend(
            dns_result.get("indicators", [])
        )

        all_findings.extend(
            dns_result.get("findings", [])
        )

        all_evidence.extend(
            dns_result.get("evidence", [])
        )

        all_indicators.extend(
            rdap_result.get("indicators", [])
        )

        all_findings.extend(
            rdap_result.get("findings", [])
        )

        all_evidence.extend(
            rdap_result.get("evidence", [])
        )

        all_indicators.extend(
            tls_result.get("indicators", [])
        )

        all_findings.extend(
            tls_result.get("findings", [])
        )

        all_evidence.extend(
            tls_result.get("evidence", [])
        )

        result["indicators"] = _dedupe_list(
            all_indicators
        )

        result["findings"] = _dedupe_findings(
            all_findings
        )

        result["evidence"] = _dedupe_list(
            all_evidence
        )

        result["pattern_count"] = len(
            result["indicators"]
        )

        result["infrastructure_analysis_detected"] = (
            bool(result["indicators"])
        )

        result["infrastructure_signal"] = (
            _calculate_infrastructure_signal(
                result["findings"]
            )
        )

        return result

    except Exception as error:
        result["error"] = (
            f"{type(error).__name__}: {str(error)}"
        )
        return result


# =========================================================
# BATCH ANALYSIS
# =========================================================

def analyze_multiple_infrastructures(
    urls: List[str],
    dns_lookup: bool = False,
    rdap_lookup: bool = False,
    tls_check: bool = False
) -> Dict[str, Any]:

    if not isinstance(urls, list):
        return {
            "success": False,
            "error": "Input must be a list of URLs",
            "results": []
        }

    results = [
        analyze_infrastructure(
            url,
            dns_lookup=dns_lookup,
            rdap_lookup=rdap_lookup,
            tls_check=tls_check
        )
        for url in urls
    ]

    detected_count = sum(
        1
        for item in results
        if item.get("infrastructure_analysis_detected")
    )

    successful_count = sum(
        1
        for item in results
        if item.get("success")
    )

    return {
        "success": True,
        "total_urls": len(urls),
        "analyzed_urls": successful_count,
        "urls_with_indicators": detected_count,
        "urls_without_indicators": (
            successful_count - detected_count
        ),
        "failed_urls": (
            len(results) - successful_count
        ),
        "results": results
    }