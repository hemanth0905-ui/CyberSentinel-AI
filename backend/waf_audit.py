"""Collect and normalize ModSecurity JSON audit events from Docker logs.

The OWASP CRS container is configured to write JSON audit records to stdout.
This collector reads the fixed container name via the Docker CLI, parses one
JSON object per line, and exposes normalized SOC alerts to FastAPI.
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

CONTAINER_NAME = "cybersentinel-waf"
POLL_INTERVAL_SECONDS = 3
LOOKBACK_SECONDS = 15
MAX_ALERTS = 500

_RULE_ID_RE = re.compile(r'\[id "(\d{6})"\]')

class ModSecurityAuditCollector:
    def __init__(self) -> None:
        self._alerts: deque[dict[str, Any]] = deque(maxlen=MAX_ALERTS)
        self._seen: set[str] = set()
        self._seen_order: deque[str] = deque(maxlen=MAX_ALERTS * 2)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_error: str | None = None
        self._last_poll: str | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="waf-audit-collector", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.collect_once()
                self._last_error = None
            except Exception as exc:  # collector must not crash the API
                self._last_error = str(exc)[:500]
            self._stop.wait(POLL_INTERVAL_SECONDS)

    def collect_once(self) -> int:
        # A short overlapping window avoids missing records during polling.
        result = subprocess.run(
            ["docker", "logs", "--since", f"{LOOKBACK_SECONDS}s", CONTAINER_NAME],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if result.returncode != 0:
            message = (result.stderr or "docker logs failed").strip()
            self._last_error = message[:500]
            return 0

        added = 0
        for line in (result.stdout + "\n" + result.stderr).splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            alert = self._to_alert(event)
            if not alert:
                continue
            event_id = alert["id"]
            with self._lock:
                if event_id in self._seen:
                    continue
                if len(self._seen_order) == self._seen_order.maxlen:
                    old = self._seen_order.popleft()
                    self._seen.discard(old)
                self._seen.add(event_id)
                self._seen_order.append(event_id)
                self._alerts.appendleft(alert)
            added += 1

        self._last_poll = datetime.now(timezone.utc).isoformat()
        return added

    @staticmethod
    def _to_alert(event: dict[str, Any]) -> dict[str, Any] | None:
        transaction = event.get("transaction") or {}
        request = event.get("request") or {}
        response = event.get("response") or {}
        audit = event.get("audit_data") or {}
        messages = audit.get("messages") or []
        if isinstance(messages, str):
            messages = [messages]
        errors = audit.get("error_messages") or []
        if isinstance(errors, str):
            errors = [errors]
        evidence_items = [str(item) for item in messages + errors if item]
        evidence_text = "\n".join(evidence_items)
        rule_ids = sorted(set(_RULE_ID_RE.findall(evidence_text)))
        # Only surface actual CRS rule matches, not ordinary health-check audits.
        if not rule_ids and not any("OWASP_CRS" in str(p) for p in audit.get("producer", [])):
            return None
        if not evidence_items:
            return None

        combined = evidence_text.lower()
        if any(token in combined for token in ("sql injection", "sqli", "attack-sqli")):
            threat_type = "SQL Injection"
            severity = "CRITICAL"
            recommendation = "Review the affected endpoint and input handling; use parameterized queries and validate inputs."
        elif any(token in combined for token in ("cross-site scripting", "xss", "attack-xss")):
            threat_type = "Cross-Site Scripting (XSS)"
            severity = "HIGH"
            recommendation = "Apply context-aware output encoding and validate/sanitize untrusted input."
        elif any(token in combined for token in ("path traversal", "directory traversal", "attack-lfi", "local file inclusion")):
            threat_type = "Path Traversal / Local File Inclusion"
            severity = "HIGH"
            recommendation = "Restrict file access to an allowlisted base directory and normalize paths."
        elif any(token in combined for token in ("remote code execution", "command injection", "attack-rce")):
            threat_type = "Command Injection / Remote Code Execution"
            severity = "CRITICAL"
            recommendation = "Remove shell construction from request paths and use safe process APIs with strict allowlists."
        else:
            threat_type = "OWASP CRS Rule Violation"
            severity = "HIGH"
            recommendation = "Review the matched CRS rules and request context before deciding on remediation."

        request_line = request.get("request_line", "Unknown request")
        match = re.match(r"^(\S+)\s+(\S+)", str(request_line))
        method, uri = (match.group(1), match.group(2)) if match else ("UNKNOWN", "Unknown")
        txid = str(transaction.get("transaction_id") or event.get("transaction_id") or "")
        if not txid:
            # Stable fallback for records without a transaction ID.
            txid = f"{transaction.get('time','unknown')}|{request_line}|{transaction.get('remote_address','unknown')}"
        source_ip = transaction.get("remote_address") or "Unknown"
        time_seen = transaction.get("time") or datetime.now(timezone.utc).isoformat()
        descriptions = []
        for item in evidence_items:
            msg = re.search(r'\[msg "([^"]+)"\]', item)
            if msg and msg.group(1) not in descriptions:
                descriptions.append(msg.group(1))
        summary = "; ".join(descriptions[:3]) or "OWASP CRS detected a suspicious HTTP request"
        anomaly = re.search(r"Total Score:\s*(\d+)", evidence_text)

        return {
            "id": txid,
            "incident_id": f"WAF-{txid}",
            "threat_type": threat_type,
            "severity": severity,
            "source_ip": source_ip,
            "destination_ip": transaction.get("local_address"),
            "description": summary,
            "evidence": evidence_text[:12000],
            "recommendation": recommendation,
            "log_source": "waf",
            "detection_engine": "ModSecurity + OWASP CRS",
            "rule_ids": rule_ids,
            "request_method": method,
            "request_uri": uri,
            "response_status": response.get("status"),
            "anomaly_score": int(anomaly.group(1)) if anomaly else None,
            "first_seen": time_seen,
            "last_seen": time_seen,
            "status": "New",
            "failed_attempts": 1,
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            alerts = list(self._alerts)
        return {
            "status": "success",
            "engine": "ModSecurity + OWASP CRS",
            "mode": "DetectionOnly",
            "inline_blocking": False,
            "collector": "running" if self._thread and self._thread.is_alive() else "stopped",
            "total_events": len(alerts),
            "alerts": alerts,
            "last_poll": self._last_poll,
            "collector_error": self._last_error,
        }

collector = ModSecurityAuditCollector()
