import json
import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

HTTP_REQUEST_SOURCES = {
    "web_server", "apache", "nginx", "modsecurity",
    "waf", "modsecurity_audit",
}
HTTP_FLOOD_THRESHOLD = 30
HTTP_FLOOD_WINDOW_SECONDS = 60

SCANNER_USER_AGENTS = (
    "sqlmap", "nikto", "nmap", "masscan",
    "acunetix", "nessus", "burp collaborator",
)

WAF_SIGNATURES = {
    "SQL Injection": (
        "union select", "information_schema", "sleep(",
        "benchmark(", "waitfor delay", "sqlmap",
        "' or 1=1", '" or 1=1', "select * from",
    ),
    "Cross-Site Scripting (XSS)": (
        "<script", "javascript:", "onerror=", "onload=",
        "<svg", "<iframe", "document.cookie",
    ),
    "Path Traversal": (
        "../", "..\\", "%2e%2e", "/etc/passwd", "/etc/shadow",
    ),
    "Command Injection": (
        "; id", "| cat", "&& whoami", "; whoami",
        "/bin/sh", "/bin/bash", "$(",
    ),
    "File Inclusion": (
        "php://input", "php://filter", "file:///",
    ),
}


def get_raw_data(log):
    raw = log.get("raw", {})
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
            return value if isinstance(value, dict) else {}
        except (json.JSONDecodeError, TypeError):
            return {}
    return {}


def get_value(log, *keys):
    for key in keys:
        value = log.get(key)
        if value not in (None, ""):
            return value

    raw = get_raw_data(log)
    lowered = {str(k).lower(): v for k, v in raw.items()}
    for key in keys:
        value = lowered.get(key.lower())
        if value not in (None, ""):
            return value
    return ""


def decode_request(value):
    value = str(value or "")
    for _ in range(2):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value.lower()


def valid_ip(value):
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except (ValueError, TypeError):
        return False


def parse_time(value):
    if not value:
        return None
    try:
        result = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        if result.tzinfo is not None:
            result = result.astimezone(timezone.utc).replace(tzinfo=None)
        return result
    except (ValueError, TypeError):
        return None


def make_alert(threat_type, source_ip, severity, description,
               evidence, recommendation, **extra):
    return {
        "threat_type": threat_type,
        "source_ip": source_ip or "Unknown",
        "severity": severity,
        "description": description,
        "log_source": "waf",
        "evidence": str(evidence)[:1000],
        "recommendation": recommendation,
        "detection_engine": "CyberSentinel WAF",
        "status": "New",
        **extra,
    }


def detect_waf_threats(logs):
    alerts = []
    requests_by_ip = defaultdict(list)

    for log in logs:
        if not isinstance(log, dict):
            continue

        source = str(log.get("log_source", "")).lower()
        event_type = str(log.get("event_type", "")).lower()
        is_web = (
            source in HTTP_REQUEST_SOURCES
            or event_type == "http_request"
            or "modsecurity" in event_type
        )
        if not is_web:
            continue

        source_ip = str(get_value(
            log, "source_ip", "client_ip", "remote_addr", "src_ip"
        )).strip()
        request_path = get_value(
            log, "request_path", "path", "uri", "url", "request_uri"
        )
        method = get_value(log, "http_method", "method", "request_method")
        details = get_value(log, "details", "message", "request")
        user_agent = get_value(log, "user_agent", "http_user_agent")
        timestamp = parse_time(get_value(log, "timestamp", "time"))

        request_text = decode_request(
            f"{request_path} {method} {details}"
        )

        for threat_name, signatures in WAF_SIGNATURES.items():
            matched = [s for s in signatures if s in request_text]
            if matched:
                alerts.append(make_alert(
                    threat_type=threat_name,
                    source_ip=source_ip,
                    severity="HIGH",
                    description=f"Suspicious HTTP request matched {threat_name} indicators.",
                    evidence=(
                        f"Request: {request_path}. Method: {method}. "
                        f"Matched indicators: {matched}"
                    ),
                    recommendation=(
                        "Inspect the HTTP request and application logs. "
                        "Confirm whether an upstream WAF blocked it."
                    ),
                    request_path=str(request_path),
                    http_method=str(method),
                    matched_indicators=matched,
                ))
                break

        ua = str(user_agent).lower()
        scanners = [tool for tool in SCANNER_USER_AGENTS if tool in ua]
        if scanners:
            alerts.append(make_alert(
                threat_type="Security Scanner Detected",
                source_ip=source_ip,
                severity="MEDIUM",
                description="HTTP user-agent matches a known security scanner.",
                evidence=f"User-Agent: {user_agent}; matched: {scanners}",
                recommendation="Confirm whether the scanner is authorized.",
                matched_indicators=scanners,
            ))

        if valid_ip(source_ip) and timestamp is not None:
            requests_by_ip[source_ip].append(timestamp)

    window = timedelta(seconds=HTTP_FLOOD_WINDOW_SECONDS)
    for source_ip, timestamps in requests_by_ip.items():
        timestamps.sort()
        left = 0
        detected = False
        for right, current in enumerate(timestamps):
            while current - timestamps[left] > window:
                left += 1
            if right - left + 1 >= HTTP_FLOOD_THRESHOLD:
                detected = True
                break

        if detected:
            alerts.append(make_alert(
                threat_type="HTTP Flood Detected",
                source_ip=source_ip,
                severity="HIGH",
                description=(
                    f"At least {HTTP_FLOOD_THRESHOLD} HTTP requests "
                    f"were observed within {HTTP_FLOOD_WINDOW_SECONDS} seconds."
                ),
                evidence=f"Source IP: {source_ip}; total events: {len(timestamps)}",
                recommendation=(
                    "Validate traffic and consider rate limiting. "
                    "Do not block solely on this heuristic."
                ),
                request_count=len(timestamps),
                time_window_seconds=HTTP_FLOOD_WINDOW_SECONDS,
            ))

    return alerts
