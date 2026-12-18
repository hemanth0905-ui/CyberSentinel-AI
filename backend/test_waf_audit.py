import unittest
from waf_audit import ModSecurityAuditCollector


def audit_event(rule_id, message, request_line="GET /?q=test HTTP/1.1"):
    return {
        "transaction": {
            "time": "18/Dec/2026:05:45:30.181187 +0530",
            "transaction_id": f"test-{rule_id}",
            "remote_address": "192.0.2.10",
            "local_address": "172.19.0.2",
        },
        "request": {"request_line": request_line},
        "response": {"status": 200},
        "audit_data": {
            "messages": [f'[file "REQUEST-942.conf"] [id "{rule_id}"] [msg "{message}"] [severity "CRITICAL"]'],
            "producer": ["ModSecurity for Apache", "OWASP_CRS/4.31.0"],
        },
    }


class WafAuditTests(unittest.TestCase):
    def test_sqli(self):
        alert = ModSecurityAuditCollector._to_alert(audit_event("942100", "SQL Injection Attack Detected via libinjection"))
        self.assertEqual(alert["threat_type"], "SQL Injection")
        self.assertIn("942100", alert["rule_ids"])
        self.assertEqual(alert["log_source"], "waf")

    def test_xss(self):
        alert = ModSecurityAuditCollector._to_alert(audit_event("941100", "Cross-Site Scripting (XSS) Attack Detected"))
        self.assertEqual(alert["threat_type"], "Cross-Site Scripting (XSS)")

    def test_path_traversal(self):
        alert = ModSecurityAuditCollector._to_alert(audit_event("930100", "Path Traversal Attack"))
        self.assertEqual(alert["threat_type"], "Path Traversal / Local File Inclusion")

    def test_health_audit_without_rule_match_is_ignored(self):
        event = audit_event("000000", "Normal request")
        event["audit_data"]["messages"] = []
        self.assertIsNone(ModSecurityAuditCollector._to_alert(event))


if __name__ == "__main__":
    unittest.main(verbosity=2)
