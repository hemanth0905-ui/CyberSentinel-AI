
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote
import json
import re
import ipaddress


# ==========================================================
# DETECTION CONFIGURATION
# ==========================================================

FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5

PORT_SCAN_THRESHOLD = 10
FIREWALL_DENY_THRESHOLD = 10

SUSPICIOUS_HTTP_STATUS_THRESHOLD = 10


# ==========================================================
# TIMESTAMP HANDLING
# ==========================================================

def parse_timestamp(value):
    if not value:
        return None

    value = str(value).strip()

    try:
        result = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        result = None

    if result is None:
        formats = [
            "%b %d %H:%M:%S",
            "%d/%b/%Y:%H:%M:%S %z",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S,%f",
        ]

        for fmt in formats:
            try:
                result = datetime.strptime(value, fmt)

                if fmt == "%b %d %H:%M:%S":
                    result = result.replace(
                        year=datetime.now().year
                    )
                break
            except ValueError:
                continue

    if result is None:
        return None

    # Convert aware timestamps to UTC-naive timestamps.
    if result.tzinfo is not None:
        result = result.astimezone(timezone.utc).replace(
            tzinfo=None
        )

    return result


# ==========================================================
# HELPER FUNCTIONS
# ==========================================================

def get_raw_data(log):
    raw = log.get("raw", "")

    if isinstance(raw, dict):
        return raw

    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return {}

    return {}


def normalize_text(value):
    return unquote(str(value or "")).lower()


def get_field(log, raw, *names):
    """Get a field from normalized or original log data."""

    for name in names:
        value = log.get(name)

        if value not in (None, ""):
            return value

    raw_lower = {
        str(key).lower(): value
        for key, value in raw.items()
    }

    for name in names:
        value = raw_lower.get(name.lower())

        if value not in (None, ""):
            return value

    return ""


def is_valid_ip(value):
    if not value:
        return False

    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def create_alert(
    threat_type,
    source_ip,
    severity,
    description,
    log_source="unknown",
    evidence="",
    recommendation="Investigate the event and validate the evidence.",
    **extra
):
    return {
        "threat_type": threat_type,
        "source_ip": source_ip or "Unknown",
        "severity": severity,
        "description": description,
        "log_source": log_source,
        "evidence": str(evidence)[:1000],
        "recommendation": recommendation,
        **extra
    }


def extract_event_id(log, raw):

    value = get_field(
        log,
        raw,
        "event_id",
        "EventID",
        "EventId",
        "eventid"
    )

    if not value:
        event_type = str(log.get("event_type", ""))

        match = re.search(
            r"\b(?:windows_event_)?(\d{3,5})\b",
            event_type,
            re.IGNORECASE
        )

        if match:
            value = match.group(1)

    return str(value)


def get_combined_text(log):

    raw = get_raw_data(log)

    parts = [
        log.get("event_type", ""),
        log.get("details", ""),
        log.get("action", ""),
        log.get("status", ""),
        log.get("request_path", ""),
        log.get("process_name", ""),
        log.get("http_method", ""),
        log.get("username", ""),
        json.dumps(raw, default=str)
    ]

    return normalize_text(" ".join(map(str, parts)))


def is_failed_login(text):

    indicators = [
        "failed_login",
        "failed password",
        "authentication failure",
        "login failed",
        "invalid user",
        "logon failure",
        "4625"
    ]

    return any(term in text for term in indicators)


def find_time_windows(timestamps):
    """Return sliding windows without losing duplicate events."""

    timestamps = sorted(timestamps)

    for start_index, start in enumerate(timestamps):

        end = start + timedelta(
            minutes=TIME_WINDOW_MINUTES
        )

        matching = [
            timestamp
            for timestamp in timestamps
            if start <= timestamp <= end
        ]

        if matching:
            yield matching


def get_source_ip(log, raw):
    value = get_field(
        log,
        raw,
        "source_ip",
        "src_ip",
        "sourceIPAddress",
        "SourceIp",
        "srcaddr",
        "client_ip",
        "remote_addr"
    )

    return str(value).strip() if value else ""


def get_destination_ip(log, raw):
    value = get_field(
        log,
        raw,
        "destination_ip",
        "dest_ip",
        "DestinationIp",
        "dstaddr"
    )

    return str(value).strip() if value else ""


# ==========================================================
# MAIN DETECTION ENGINE
# ==========================================================

def detect_threats(logs):

    alerts = []

    failed_logins = defaultdict(list)
    scanned_ports = defaultdict(set)
    firewall_denials = defaultdict(list)
    suspicious_http_statuses = defaultdict(list)

    seen_alerts = set()

    def add_alert(alert):

        key = (
            alert["threat_type"],
            alert["source_ip"],
            alert["description"]
        )

        if key in seen_alerts:
            return

        seen_alerts.add(key)
        alerts.append(alert)

    # ======================================================
    # PROCESS EVERY LOG RECORD
    # ======================================================

    for log in logs:

        raw = get_raw_data(log)

        event = normalize_text(
            log.get("event_type", "")
        )

        details = normalize_text(
            log.get("details", "")
        )

        action = normalize_text(
            log.get("action", "")
        )

        status = normalize_text(
            log.get("status", "")
        )

        source_ip = get_source_ip(log, raw)

        destination_ip = get_destination_ip(log, raw)

        timestamp = parse_timestamp(
            log.get("timestamp")
        )

        log_source = str(
            log.get("log_source", "unknown")
        ).lower()

        combined = get_combined_text(log)

        event_id = extract_event_id(log, raw)

        event_source = str(
            get_field(
                log,
                raw,
                "event_source",
                "eventSource",
                "provider"
            )
        )

        # ==================================================
        # 1. BRUTE-FORCE DETECTION
        # ==================================================

        if is_failed_login(combined):

            if source_ip and timestamp:

                failed_logins[source_ip].append({
                    "timestamp": timestamp,
                    "username": log.get("username", ""),
                    "log_source": log_source,
                    "evidence": combined[:500]
                })

        # ==================================================
        # 2. PORT SCANNING DETECTION
        # ==================================================

        port = get_field(
            log,
            raw,
            "destination_port",
            "dest_port",
            "dst_port",
            "dstport",
            "dport",
            "DestinationPort"
        )

        if source_ip and port:

            try:
                port_number = int(port)

                if 1 <= port_number <= 65535:
                    scanned_ports[source_ip].add(
                        port_number
                    )

            except (ValueError, TypeError):
                pass

        # ==================================================
        # 3. FIREWALL DENIAL DETECTION
        # ==================================================

        firewall_indicators = [
            "deny",
            "denied",
            "drop",
            "blocked",
            "block",
            "firewall_deny",
            "connection_rejected"
        ]

        firewall_action = (
            action or status or event
        )

        if (
            any(
                term in firewall_action
                for term in firewall_indicators
            )
            and source_ip
            and timestamp
        ):

            firewall_denials[source_ip].append(
                timestamp
            )


        # ==================================================
        # 4. WEB ATTACK DETECTION
        # ==================================================

        # Only inspect actual web-server events.
        # Do not inspect Windows, Linux or Sysmon process logs.

        if log_source in ("web_server", "apache", "nginx"):

            web_patterns = {

                "Possible SQL Injection": [
                    "union select",
                    "information_schema",
                    "sqlmap",
                    "or 1=1",
                    "sleep(",
                    "benchmark("
                ],

                "Possible Cross-Site Scripting": [
                    "<script",
                    "javascript:",
                    "onerror=",
                    "onload=",
                    "%3cscript"
                ],

                "Possible Directory Traversal": [
                    "../",
                    "..%2f",
                    "%2e%2e",
                    "..\\"
                ],

                "Possible Command Injection": [
                    ";cat ",
                    "|cat ",
                    "&&cat ",
                    "/bin/sh",
                    "/bin/bash",
                    ";whoami",
                    "&&whoami",
                    "|whoami",
                    ";id",
                    "&&id"
                ]
            }

            request_path = normalize_text(
                log.get("request_path", "")
            )

            http_method = normalize_text(
                log.get("http_method", "")
            )

            details = normalize_text(
                log.get("details", "")
            )

            # Inspect HTTP request information only.
            web_text = unquote(
                request_path + " " + http_method + " " + details
            ).lower()

            for threat_name, patterns in web_patterns.items():

                matched = [
                    pattern
                    for pattern in patterns
                    if pattern in web_text
                ]

                if matched:

                    add_alert(
                        create_alert(
                            threat_type=threat_name,
                            source_ip=source_ip,
                            severity="HIGH",
                            description=(
                                f"Suspicious web request indicator "
                                f"detected: {threat_name}."
                            ),
                            log_source=log_source,
                            evidence=(
                                f"Matched indicators: {matched}. "
                                f"Request: {request_path}"
                            ),
                            recommendation=(
                                "Review the HTTP request, inspect "
                                "the affected endpoint, and check "
                                "application security logs."
                            ),
                            destination_ip=destination_ip
                        )
                    )

                    break


        # ==================================================
        # 5. WINDOWS SECURITY EVENT DETECTION
        # ==================================================

        windows_events = {

            "4720": (
                "Windows User Account Created",
                "MEDIUM",
                "A new Windows user account was created."
            ),

            "4722": (
                "Windows Account Enabled",
                "MEDIUM",
                "A Windows user account was enabled."
            ),

            "4728": (
                "Windows Account Added to Global Group",
                "HIGH",
                "An account was added to a security-enabled global group."
            ),

            "4732": (
                "Windows Local Group Membership Changed",
                "HIGH",
                "An account was added to a security-enabled local group."
            ),

            "4756": (
                "Windows Universal Group Membership Changed",
                "HIGH",
                "An account was added to a security-enabled universal group."
            ),

            "1102": (
                "Windows Security Audit Log Cleared",
                "HIGH",
                "The Windows Security audit log was cleared."
            )
        }

        if event_id in windows_events:

            name, severity, description = (
                windows_events[event_id]
            )

            add_alert(
                create_alert(
                    threat_type=name,
                    source_ip=source_ip,
                    severity=severity,
                    description=description,
                    log_source=log_source,
                    evidence=combined,
                    recommendation=(
                        "Review the account, actor, "
                        "event details and surrounding security events."
                    ),
                    event_id=event_id
                )
            )

        # Event 4672 requires contextual review.
        if event_id == "4672":

            add_alert(
                create_alert(
                    threat_type="Special Privileges Assigned",
                    source_ip=source_ip,
                    severity="LOW",
                    description=(
                        "Windows recorded special privileges "
                        "assigned to a logon session."
                    ),
                    log_source=log_source,
                    evidence=combined,
                    recommendation=(
                        "Verify the account and whether the "
                        "privileges are expected for its role."
                    ),
                    event_id=event_id
                )
            )

        # ==================================================
        # 6. SYSMON DETECTION
        # ==================================================

        process_name = normalize_text(
            get_field(
                log,
                raw,
                "process_name",
                "Image",
                "ProcessName"
            )
        )

        command_line = normalize_text(
            get_field(
                log,
                raw,
                "CommandLine",
                "command_line"
            )
        )

        parent_process = normalize_text(
            get_field(
                log,
                raw,
                "ParentImage",
                "parent_image"
            )
        )

        sysmon_event_ids = {
            "1": "Process Creation",
            "3": "Network Connection",
            "7": "Image Loaded",
            "10": "Process Access",
            "11": "File Created",
            "22": "DNS Query"
        }

        is_sysmon = (
            "sysmon" in log_source
            or "sysmon" in event_source.lower()
            or event.startswith("sysmon")
        )

        if is_sysmon:

            if event_id in sysmon_event_ids:

                event_name = sysmon_event_ids[event_id]

                # Event 3 and other routine events are not
                # automatically classified as malicious.
                if event_id in ("3", "10"):

                    evidence = (
                        f"Sysmon event: {event_name}. "
                        f"Process: {process_name}. "
                        f"Parent: {parent_process}."
                    )

                else:
                    evidence = (
                        f"Sysmon event: {event_name}. "
                        f"Process: {process_name}."
                    )

            suspicious_commands = [
                "encodedcommand",
                "frombase64string",
                "downloadstring",
                "invoke-expression",
                "powershell -enc",
                "mimikatz",
                "sekurlsa",
                "vssadmin delete shadows",
                "wevtutil cl",
                "reg save hklm",
                "procdump"
            ]

            matches = [
                indicator
                for indicator in suspicious_commands
                if indicator in command_line
            ]

            if matches:

                add_alert(
                    create_alert(
                        threat_type="Suspicious Process Execution",
                        source_ip=source_ip,
                        severity="HIGH",
                        description=(
                            "A process command line contains "
                            "suspicious execution indicators."
                        ),
                        log_source="sysmon",
                        evidence=(
                            f"Process: {process_name}. "
                            f"Parent: {parent_process}. "
                            f"Matched indicators: {matches}. "
                            f"Command: {command_line}"
                        ),
                        recommendation=(
                            "Inspect the process tree, command line, "
                            "parent process and related endpoint events."
                        ),
                        event_id=event_id
                    )
                )

            suspicious_names = [
                "mimikatz.exe",
                "psexec.exe",
                "procdump.exe"
            ]

            if any(
                name in process_name
                for name in suspicious_names
            ):

                add_alert(
                    create_alert(
                        threat_type="Suspicious Process Detected",
                        source_ip=source_ip,
                        severity="HIGH",
                        description=(
                            "A process name associated with "
                            "security investigation or abuse was observed."
                        ),
                        log_source="sysmon",
                        evidence=(
                            f"Process: {process_name}. "
                            f"Parent: {parent_process}"
                        ),
                        recommendation=(
                            "Validate the process path, signer, "
                            "parent process and execution context."
                        ),
                        event_id=event_id
                    )
                )

        # ==================================================
        # 7. LINUX AUTHENTICATION EVENTS
        # ==================================================

        linux_indicators = {

            "invalid_user_login": (
                "Linux Invalid User Login",
                "MEDIUM"
            ),

            "sudo_activity": (
                "Linux Sudo Activity",
                "LOW"
            ),

            "successful_login": (
                "Linux Successful Login",
                "INFO"
            )
        }

        for indicator, values in linux_indicators.items():

            if indicator in event:

                name, severity = values

                add_alert(
                    create_alert(
                        threat_type=name,
                        source_ip=source_ip,
                        severity=severity,
                        description=(
                            f"Linux authentication activity "
                            f"detected: {name}."
                        ),
                        log_source=log_source,
                        evidence=combined,
                        recommendation=(
                            "Review the username, source IP, "
                            "authentication result and surrounding events."
                        )
                    )
                )

        # ==================================================
        # 8. AWS CLOUDTRAIL DETECTION
        # ==================================================

        cloud_event = str(
            get_field(
                log,
                raw,
                "eventName",
                "event_name"
            )
        )

        cloud_source = str(
            get_field(
                log,
                raw,
                "eventSource",
                "event_source"
            )
        )

        cloud_error = str(
            get_field(
                log,
                raw,
                "errorCode",
                "error_code"
            )
        )

        identity = get_field(
            log,
            raw,
            "userIdentity",
            "user_identity"
        )

        if not isinstance(identity, dict):
            identity = {}

        identity_type = str(
            identity.get("type", "")
        ).lower()

        is_cloudtrail = (
            "cloudtrail" in log_source
            or bool(cloud_source)
        )

        if is_cloudtrail:

            cloud_event_lower = cloud_event.lower()

            cloud_rules = {

                "IAM Policy Modification": (
                    [
                        "putuserpolicy",
                        "putrolepolicy",
                        "attachuserpolicy",
                        "attachrolepolicy",
                        "attachgrouppolicy"
                    ],
                    "HIGH",
                    "An AWS IAM policy modification was recorded."
                ),

                "Access Key Creation": (
                    ["createaccesskey"],
                    "HIGH",
                    "An AWS access key was created."
                ),

                "CloudTrail Logging Modification": (
                    [
                        "stoplogging",
                        "deletetrail",
                        "updatetrail"
                    ],
                    "HIGH",
                    "AWS CloudTrail logging configuration changed."
                ),

                "Security Group Modification": (
                    [
                        "authorizesecuritygroupingress",
                        "authorizesecuritygroupegress",
                        "revokesecuritygroupingress",
                        "revokesecuritygroupegress"
                    ],
                    "MEDIUM",
                    "An AWS security group rule was modified."
                ),

                "IAM User Creation": (
                    ["createuser"],
                    "MEDIUM",
                    "An AWS IAM user was created."
                )
            }

            # Failed AWS console login.
            if (
                cloud_event_lower == "consolelogin"
                and cloud_error
            ):

                add_alert(
                    create_alert(
                        threat_type="AWS Console Login Failure",
                        source_ip=source_ip,
                        severity="MEDIUM",
                        description=(
                            "An AWS console login attempt failed."
                        ),
                        log_source="aws_cloudtrail",
                        evidence=(
                            f"Event: {cloud_event}. "
                            f"Error: {cloud_error}"
                        ),
                        recommendation=(
                            "Review the identity, source IP, "
                            "authentication history and related login attempts."
                        ),
                        event_name=cloud_event,
                        error_code=cloud_error
                    )
                )

            # Successful or recorded administrative changes.
            for name, rule in cloud_rules.items():

                indicators, severity, description = rule

                if cloud_event_lower in indicators:

                    add_alert(
                        create_alert(
                            threat_type=name,
                            source_ip=source_ip,
                            severity=severity,
                            description=description,
                            log_source="aws_cloudtrail",
                            evidence=(
                                f"Event: {cloud_event}. "
                                f"Service: {cloud_source}. "
                                f"Identity type: {identity_type}."
                            ),
                            recommendation=(
                                "Verify the actor, account, resource, "
                                "event time and authorization for this change."
                            ),
                            event_name=cloud_event
                        )
                    )

            # Root identity activity is noteworthy, not
            # automatically proof of compromise.
            if identity_type == "root":

                add_alert(
                    create_alert(
                        threat_type="AWS Root Account Activity",
                        source_ip=source_ip,
                        severity="HIGH",
                        description=(
                            "An AWS event associated with the root "
                            "identity was observed. Validate whether "
                            "the activity was authorized."
                        ),
                        log_source="aws_cloudtrail",
                        evidence=(
                            f"Event: {cloud_event}. "
                            f"Service: {cloud_source}."
                        ),
                        recommendation=(
                            "Verify root account usage, MFA, "
                            "actor identity and change authorization."
                        ),
                        event_name=cloud_event
                    )
                )

        # ==================================================
        # 9. SUSPICIOUS HTTP STATUS BURSTS
        # ==================================================

        http_status = str(
            log.get("http_status")
            or log.get("status")
            or ""
        )

        if (
            http_status in ("401", "403")
            and source_ip
            and timestamp
        ):

            suspicious_http_statuses[source_ip].append(
                timestamp
            )

    # ======================================================
    # CORRELATION 1: BRUTE FORCE
    # ======================================================

    for ip, events in failed_logins.items():

        events.sort(
            key=lambda item: item["timestamp"]
        )

        timestamps = [
            item["timestamp"]
            for item in events
        ]

        for matching in find_time_windows(timestamps):

            if len(matching) >= FAILED_LOGIN_THRESHOLD:

                add_alert(
                    create_alert(
                        threat_type="Brute Force Attack",
                        source_ip=ip,
                        severity="HIGH",
                        description=(
                            f"{len(matching)} failed login attempts "
                            f"from {ip} within "
                            f"{TIME_WINDOW_MINUTES} minutes."
                        ),
                        log_source="authentication",
                        evidence=(
                            events[0]["evidence"]
                        ),
                        recommendation=(
                            "Review authentication logs, identify "
                            "targeted accounts, check for successful "
                            "logins and verify MFA."
                        ),
                        failed_attempts=len(matching),
                        time_window_minutes=TIME_WINDOW_MINUTES,
                        first_seen=matching[0].isoformat(),
                        last_seen=matching[-1].isoformat()
                    )
                )

                break

    # ======================================================
    # CORRELATION 2: PORT SCANNING
    # ======================================================

    for ip, ports in scanned_ports.items():

        if len(ports) >= PORT_SCAN_THRESHOLD:

            add_alert(
                create_alert(
                    threat_type="Possible Port Scanning",
                    source_ip=ip,
                    severity="MEDIUM",
                    description=(
                        f"{ip} contacted {len(ports)} "
                        f"distinct destination ports."
                    ),
                    log_source="network",
                    evidence=(
                        f"Observed destination ports: "
                        f"{', '.join(map(str, sorted(ports)))}"
                    ),
                    recommendation=(
                        "Review firewall and network flow records "
                        "to determine whether the connections are "
                        "authorized scanning or normal activity."
                    ),
                    unique_ports=len(ports)
                )
            )

    # ======================================================
    # CORRELATION 3: FIREWALL DENIAL BURSTS
    # ======================================================

    for ip, timestamps in firewall_denials.items():

        for matching in find_time_windows(timestamps):

            if len(matching) >= FIREWALL_DENY_THRESHOLD:

                add_alert(
                    create_alert(
                        threat_type="Repeated Firewall Denials",
                        source_ip=ip,
                        severity="MEDIUM",
                        description=(
                            f"{len(matching)} firewall denial events "
                            f"from {ip} within "
                            f"{TIME_WINDOW_MINUTES} minutes."
                        ),
                        log_source="firewall",
                        evidence=(
                            f"Repeated denial events: {len(matching)}"
                        ),
                        recommendation=(
                            "Review destination ports, firewall rules "
                            "and network connection patterns."
                        ),
                        denied_attempts=len(matching)
                    )
                )

                break

    # ======================================================
    # CORRELATION 4: HTTP AUTHORIZATION FAILURE BURSTS
    # ======================================================

    for ip, timestamps in suspicious_http_statuses.items():

        for matching in find_time_windows(timestamps):

            if len(matching) >= SUSPICIOUS_HTTP_STATUS_THRESHOLD:

                add_alert(
                    create_alert(
                        threat_type="Repeated HTTP Authorization Failures",
                        source_ip=ip,
                        severity="MEDIUM",
                        description=(
                            f"{len(matching)} HTTP 401/403 responses "
                            f"from {ip} within "
                            f"{TIME_WINDOW_MINUTES} minutes."
                        ),
                        log_source="web_server",
                        evidence=(
                            f"HTTP authorization failures: {len(matching)}"
                        ),
                        recommendation=(
                            "Review requested resources, account activity "
                            "and access-control logs."
                        ),
                        failed_requests=len(matching)
                    )
                )

                break

    return alerts
