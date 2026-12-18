from detection.waf_detector import detect_waf_threats


def make_log(path, second=0, source_ip="192.0.2.10"):
    return {
        "timestamp": f"2026-12-18T10:00:{second:02d}+00:00",
        "log_source": "web_server",
        "event_type": "http_request",
        "source_ip": source_ip,
        "http_method": "GET",
        "request_path": path,
        "details": f"GET {path}",
    }


def main():
    logs = [
        make_log("/search?q=UNION%20SELECT%20password"),
        make_log("/page?q=%3Cscript%3Ealert(1)%3C/script%3E", 1,
                 "192.0.2.11"),
        make_log("/../../etc/passwd", 2, "192.0.2.12"),
        make_log("/", 3, "192.0.2.13"),
    ]

    # 30 requests within the same 60-second interval.
    for second in range(30):
        logs.append(make_log(f"/normal/{second}", second,
                             "192.0.2.14"))

    alerts = detect_waf_threats(logs)
    detected = {alert["threat_type"] for alert in alerts}

    print("Detected alert types:")
    for name in sorted(detected):
        print("-", name)

    expected = {
        "SQL Injection",
        "Cross-Site Scripting (XSS)",
        "Path Traversal",
        "HTTP Flood Detected",
    }

    missing = expected - detected
    if missing:
        raise SystemExit(f"FAILED. Missing detections: {sorted(missing)}")

    print("\nPASS: All expected WAF test cases were detected.")


if __name__ == "__main__":
    main()
