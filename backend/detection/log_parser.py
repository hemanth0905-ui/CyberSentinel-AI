
import csv
import json
import re
import xml.etree.ElementTree as ET

from io import StringIO
from datetime import datetime


# ==========================================================
# CONFIGURATION
# ==========================================================

SUPPORTED_EXTENSIONS = {
    "csv", "json", "jsonl", "ndjson", "xml", "log", "txt"
}


# ==========================================================
# KEY NORMALIZATION
# ==========================================================

def normalize_key(key):
    """Convert camelCase, spaces and hyphens to snake_case."""
    key = str(key).strip()
    key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return key.lower().replace(" ", "_").replace("-", "_")


# ==========================================================
# TIMESTAMP NORMALIZATION
# ==========================================================

def normalize_timestamp(value):
    if value in (None, ""):
        return ""

    value = str(value).strip()

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        ).isoformat()
    except ValueError:
        pass

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S,%f",
        "%Y-%m-%d %H:%M:%S.%f%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%d/%b/%Y:%H:%M:%S %z",
        "%b %d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(value, fmt).isoformat()
        except ValueError:
            continue

    return value


# ==========================================================
# MACOS EVENT CLASSIFICATION
# ==========================================================

def classify_macos_event(message):
    text = str(message).lower()

    # Only explicit authentication failures count.
    failed_patterns = [
        "authentication failed",
        "authenticationfailure",
        "auth failed",
        "invalid credentials",
        "incorrect password",
        "password authentication failed",
        "failed to authenticate",
        "authentication denied",
    ]

    if any(pattern in text for pattern in failed_patterns):
        return "failed_login"

    success_patterns = [
        "authentication succeeded",
        "successfully authenticated",
        "authentication successful",
    ]

    if any(pattern in text for pattern in success_patterns):
        return "successful_login"

    if "authorization denied" in text:
        return "authorization_denied"

    if "permission denied" in text:
        return "permission_denied"

    if "sudo" in text and (
        "command" in text or "session opened" in text
    ):
        return "sudo_activity"

    return "macos_system_event"


# ==========================================================
# COMMON EVENT NORMALIZATION
# ==========================================================

def normalize_event(data, source="unknown"):

    # Normalize all incoming field names first.
    data = {
        normalize_key(key): value
        for key, value in data.items()
        if key is not None
    }

    def get_value(*keys):
        for key in keys:
            normalized_key = normalize_key(key)
            value = data.get(normalized_key)

            if value not in (None, ""):
                return value

        return ""

    # Timestamp
    timestamp = get_value(
        "timestamp",
        "time",
        "@timestamp",
        "date",
        "datetime",
        "event_time",
        "eventtime",
        "timecreated",
        "timecreated_systemtime",
    )

    # Source IP
    source_ip = get_value(
        "source_ip",
        "src_ip",
        "src",
        "client_ip",
        "remote_addr",
        "ip_address",
        "ipaddress",
        "sourceaddress",
        "sourceip",
        "sourceipaddress",
        "srcaddr",
        "source_address",
        "clientaddress",
    )

    # Destination IP
    destination_ip = get_value(
        "destination_ip",
        "dest_ip",
        "dst_ip",
        "dst",
        "server_ip",
        "destinationaddress",
        "destinationip",
        "destinationipaddress",
        "dstaddr",
        "destination_address",
    )

    # Event ID
    event_id = get_value(
        "event_id",
        "eventid",
        "id",
    )

    # macOS event message
    mac_message = get_value(
        "event_message",
        "eventmessage",
    )

    # Event classification
    event_type = get_value(
        "event_type",
        "event_name",
        "eventname",
        "event",
        "action",
        "activity",
        "operation",
        "signature",
        "message_type",
        "description",
        "event_id",
        "eventid",
        "message",
    )

    # Windows Event ID 4625
    if source == "windows" and str(event_id) == "4625":
        event_type = "failed_login"

    # macOS Unified Logs
    elif source == "macos":
        event_type = classify_macos_event(mac_message)

    # Username
    username = get_value(
        "username",
        "user",
        "account_name",
        "subjectusername",
        "targetusername",
        "user_name",
        "principal",
        "useridentity_username",
    )

    # Ports
    destination_port = get_value(
        "destination_port",
        "dest_port",
        "dst_port",
        "dport",
        "destinationport",
    )

    source_port = get_value(
        "source_port",
        "src_port",
        "sport",
        "sourceport",
    )

    # Action
    action = get_value(
        "action",
        "firewall_action",
    )

    # Status
    status = get_value(
        "status",
        "result",
        "outcome",
        "response_code",
        "status_code",
    )

    # Event details
    details = get_value(
        "details",
        "event_message",
        "eventmessage",
        "message",
        "description",
        "command_line",
        "commandline",
    )

    normalized = {
        "timestamp": normalize_timestamp(timestamp),
        "source_ip": str(source_ip),
        "destination_ip": str(destination_ip),
        "source_port": str(source_port),
        "destination_port": str(destination_port),
        "event_type": str(
            event_type or "unknown"
        ).strip().lower(),
        "username": str(username),
        "action": str(action).lower(),
        "status": str(status).lower(),
        "log_source": source,
        "details": str(
            details or event_type or "No additional details"
        ),
        "raw": json.dumps(data, default=str),
    }

    # Host metadata
    normalized["hostname"] = str(
        get_value("hostname", "computer", "host")
    )

    # Process metadata
    # macOS uses processImagePath and senderImagePath.
    normalized["process_name"] = str(
        get_value(
            "process_name",
            "image",
            "processname",
            "process_image_path",
            "processimagepath",
            "sender_image_path",
            "senderimagepath",
        )
    )

    normalized["process_id"] = str(
        get_value(
            "process_id",
            "processid",
            "pid",
        )
    )

    normalized["command_line"] = str(
        get_value(
            "command_line",
            "commandline",
            "process_command_line",
        )
    )

    normalized["parent_process"] = str(
        get_value(
            "parent_image",
            "parentimage",
            "parent_process",
            "parentprocessname",
        )
    )

    # Web metadata
    normalized["request_path"] = str(
        get_value("request_path", "path", "uri", "url")
    )

    normalized["http_method"] = str(
        get_value("http_method", "method", "request_method")
    )

    normalized["http_status"] = str(
        get_value("http_status", "status_code", "sc_status")
    )

    normalized["event_id"] = str(event_id)

    # Event provider
    normalized["event_provider"] = str(
        get_value(
            "provider",
            "provider_name",
            "event_source",
            "eventsource",
            "subsystem",
        )
    )

    # macOS-specific metadata
    normalized["subsystem"] = str(
        get_value("subsystem")
    )

    normalized["category"] = str(
        get_value("category")
    )

    normalized["message_type"] = str(
        get_value("message_type", "messagetype")
    )

    normalized["user_id"] = str(
        get_value("user_id", "userid")
    )

    return normalized


# ==========================================================
# CSV PARSER
# ==========================================================

def parse_csv_logs(content, source="csv"):

    try:
        reader = csv.DictReader(StringIO(content))

        if not reader.fieldnames:
            raise ValueError("CSV file has no header row")

        records = []

        for row in reader:
            if not any(value for value in row.values()):
                continue

            records.append(
                normalize_event(row, source)
            )

        if not records:
            raise ValueError("CSV file contains no log records")

        return records

    except csv.Error as error:
        raise ValueError(f"Invalid CSV file: {error}")


# ==========================================================
# JSON RECORD FLATTENING
# ==========================================================

def flatten_json_records(data):

    if isinstance(data, list):
        records = []

        for item in data:
            records.extend(
                flatten_json_records(item)
            )

        return records

    if not isinstance(data, dict):
        return []

    # AWS CloudTrail
    if isinstance(data.get("Records"), list):
        return flatten_json_records(data["Records"])

    for key in ("events", "value", "results"):
        if isinstance(data.get(key), list):
            return flatten_json_records(data[key])

    return [data]


# ==========================================================
# JSON SOURCE DETECTION
# ==========================================================

def detect_json_source(record):

    keys = {
        normalize_key(key)
        for key in record.keys()
    }

    # macOS Unified Logs
    if (
        "process_image_path" in keys
        or "sender_image_path" in keys
        or "mach_timestamp" in keys
        or (
            "subsystem" in keys
            and "event_message" in keys
        )
    ):
        return "macos"

    # AWS CloudTrail
    if (
        "event_source" in keys
        or "user_identity" in keys
    ):
        return "aws_cloudtrail"

    # Sysmon
    if (
        "process_guid" in keys
        or "parent_image" in keys
        or "parent_process_guid" in keys
        or (
            "image" in keys
            and (
                "process_id" in keys
                or "command_line" in keys
            )
        )
    ):
        return "sysmon"

    # Windows Event Viewer
    if (
        "event_id" in keys
        or "computer" in keys
        or "provider" in keys
        or "event_record_id" in keys
    ):
        return "windows"

    # Firewall
    if "srcaddr" in keys or "dstaddr" in keys:
        return "firewall"

    return "json"


# ==========================================================
# JSON / JSONL / CLOUDTRAIL / SYSMON / MACOS PARSER
# ==========================================================

def parse_json_logs(content, source="json"):

    try:
        data = json.loads(content)
        records = flatten_json_records(data)

    except json.JSONDecodeError:
        # JSON Lines / NDJSON support
        records = []

        for line_number, line in enumerate(
            content.splitlines(), start=1
        ):
            line = line.strip()

            if not line:
                continue

            try:
                item = json.loads(line)

                records.extend(
                    flatten_json_records(item)
                )

            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}: {error}"
                )

    normalized = []

    for record in records:

        if not isinstance(record, dict):
            continue

        detected_source = (
            source
            if source != "json"
            else detect_json_source(record)
        )

        normalized.append(
            normalize_event(record, detected_source)
        )

    if not normalized:
        raise ValueError(
            "JSON file contains no valid event records"
        )

    return normalized


# ==========================================================
# WINDOWS EVENT VIEWER / SYSMON XML PARSER
# ==========================================================

def parse_windows_xml(content):

    try:
        root = ET.fromstring(content)

    except ET.ParseError as error:
        raise ValueError(
            f"Invalid Windows XML: {error}"
        )

    records = []

    for event in root.iter():

        if not event.tag.endswith("Event"):
            continue

        system = next(
            (
                child for child in event
                if child.tag.endswith("System")
            ),
            None,
        )

        if system is None:
            continue

        fields = {}

        for element in system.iter():

            tag = element.tag.split("}")[-1].lower()

            if element.text and element.text.strip():
                fields[tag] = element.text.strip()

            for key, value in element.attrib.items():
                fields[f"{tag}_{key.lower()}"] = value

        event_id = fields.get("eventid", "unknown")

        timestamp = fields.get(
            "timecreated_systemtime", ""
        )

        event_data = {}

        for element in event.iter():

            if element.tag.endswith("Data"):

                name = element.attrib.get("Name", "")

                if name:
                    event_data[normalize_key(name)] = (
                        element.text or ""
                    )

        event_data.update(fields)

        event_data["event_type"] = (
            f"windows_event_{event_id}"
        )

        event_data["event_id"] = event_id
        event_data["timestamp"] = timestamp

        provider = fields.get("provider_name", "")

        source = (
            "sysmon"
            if "sysmon" in provider.lower()
            else "windows"
        )

        records.append(
            normalize_event(event_data, source)
        )

    if not records:
        raise ValueError(
            "No Windows event records found in XML"
        )

    return records


# ==========================================================
# LINUX AUTH.LOG / SYSLOG PARSER
# ==========================================================

LINUX_PATTERN = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(\S+)\s+(.*)$"
)

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|\b[0-9a-fA-F:]{3,}\b"
)


def classify_linux_event(message):

    text = message.lower()

    if "invalid user" in text:
        return "invalid_user_login"

    if (
        "failed password" in text
        or "authentication failure" in text
        or "failed login" in text
    ):
        return "failed_login"

    if (
        "accepted password" in text
        or "accepted publickey" in text
    ):
        return "successful_login"

    if "sudo:" in text:
        return "sudo_activity"

    if "session opened" in text:
        return "session_opened"

    if "session closed" in text:
        return "session_closed"

    return "linux_system_event"


def parse_linux_line(line):

    line = line.strip()

    if not line:
        return None

    match = LINUX_PATTERN.match(line)

    if match:
        timestamp, hostname, message = match.groups()
    else:
        timestamp = ""
        hostname = ""
        message = line

    ip_match = IP_PATTERN.search(message)

    user_match = re.search(
        r"(?:for|user=)\s+"
        r"(?:invalid user\s+)?"
        r"([a-zA-Z0-9_.-]+)",
        message,
        re.IGNORECASE,
    )

    port_match = re.search(
        r"\bport\s+(\d+)\b",
        message,
        re.IGNORECASE,
    )

    return normalize_event({
        "timestamp": timestamp,
        "source_ip": (
            ip_match.group(0)
            if ip_match else ""
        ),
        "source_port": (
            port_match.group(1)
            if port_match else ""
        ),
        "username": (
            user_match.group(1)
            if user_match else ""
        ),
        "event_type": classify_linux_event(message),
        "message": message,
        "hostname": hostname,
    }, "linux")


# ==========================================================
# APACHE / NGINX WEB SERVER PARSER
# ==========================================================

WEB_PATTERN = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+'
    r'\[([^\]]+)\]\s+'
    r'"(\S+)\s+(\S+)\s+[^"]*"\s+'
    r'(\d{3})\s+(\S+)'
)


def parse_web_line(line):

    match = WEB_PATTERN.match(line.strip())

    if not match:
        return None

    ip, timestamp, method, path, status, size = (
        match.groups()
    )

    return normalize_event({
        "timestamp": timestamp,
        "source_ip": ip,
        "event_type": "http_request",
        "http_method": method,
        "request_path": path,
        "http_status": status,
        "details": f"{method} {path} HTTP {status}",
        "response_size": size,
    }, "web_server")


# ==========================================================
# FIREWALL KEY-VALUE LOG PARSER
# ==========================================================

def parse_firewall_line(line):

    pairs = re.findall(
        r'([A-Za-z_][A-Za-z0-9_]*)='
        r'(?:"([^"]*)"|(\S+))',
        line,
    )

    if not pairs:
        return None

    data = {}

    for key, quoted, plain in pairs:
        data[key] = quoted or plain

    data["message"] = line

    record = normalize_event(data, "firewall")
    record["details"] = line

    return record


# ==========================================================
# RAW TEXT PARSER
# ==========================================================

def parse_text_logs(content, source="text"):

    records = []

    for line_number, line in enumerate(
        content.splitlines(), start=1
    ):

        line = line.strip()

        if not line:
            continue

        record = None

        if source == "linux":
            record = parse_linux_line(line)

        elif source == "web_server":
            record = parse_web_line(line)

        elif source == "firewall":
            record = parse_firewall_line(line)

        else:
            record = (
                parse_linux_line(line)
                or parse_web_line(line)
                or parse_firewall_line(line)
            )

        if record is None:

            record = normalize_event({
                "event_type": "unclassified",
                "message": line,
                "line_number": line_number,
            }, source)

        records.append(record)

    if not records:
        raise ValueError(
            "Text log file contains no records"
        )

    return records


# ==========================================================
# UNIVERSAL FILE PARSER
# ==========================================================

def parse_log_file(content, filename):

    filename = filename.lower()

    if "." not in filename:
        raise ValueError(
            "File must have a supported extension"
        )

    extension = filename.rsplit(".", 1)[-1]

    if extension not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            "Supported formats: CSV, JSON, JSONL, "
            "NDJSON, XML, LOG and TXT"
        )

    # CSV
    if extension == "csv":
        return parse_csv_logs(content, "csv")

    # JSON / CloudTrail / Sysmon / macOS
    if extension in ("json", "jsonl", "ndjson"):
        return parse_json_logs(content)

    # Windows / Sysmon XML
    if extension == "xml":
        return parse_windows_xml(content)

    # LOG / TXT
    if extension in ("log", "txt"):

        if (
            filename.endswith("auth.log")
            or "secure" in filename
            or "linux" in filename
        ):
            return parse_text_logs(
                content, "linux"
            )

        if (
            "access" in filename
            or "nginx" in filename
            or "apache" in filename
        ):
            return parse_text_logs(
                content, "web_server"
            )

        if "firewall" in filename:
            return parse_text_logs(
                content, "firewall"
            )

        return parse_text_logs(
            content, "text"
        )
