from telegram_bot import format_alert


def test_alert_contains_required_fields():
    msg = format_alert(
        "CRITICAL", "New Vulnerability Detected",
        [("CVE", "CVE-2026-0001"), ("Source", "NVD")],
        "https://nvd.nist.gov/vuln/detail/CVE-2026-0001", "2026-11-30")
    for part in ("CRITICAL", "Cyber Intelligence Alert", "CVE-2026-0001",
                 "Source: NVD", "Verification required", "2026-11-30",
                 "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"):
        assert part in msg


def test_alert_lines_are_ordered_heading_before_fields():
    msg = format_alert("HIGH", "Heading", [("K", "V")], "https://x.test", "d")
    assert msg.index("Heading") < msg.index("K: V") < msg.index("Link:")
