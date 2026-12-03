import sqlite3
from datetime import date

import pytest

import weekly_summary as ws

TODAY = date(2026, 12, 4)  # window: 28 Nov - 4 Dec, previous: 21 - 27 Nov


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.execute("""CREATE TABLE kev (cve_id TEXT, vendor TEXT, product TEXT, name TEXT,
                 date_added TEXT, description TEXT, required_action TEXT, due_date TEXT,
                 ransomware_use TEXT)""")
    c.execute("""CREATE TABLE cve_nvd (cve_id TEXT, published TEXT, severity TEXT,
                 score REAL, description TEXT)""")
    c.execute("""CREATE TABLE ghsa (ghsa_id TEXT, cve_id TEXT, severity TEXT, summary TEXT,
                 packages TEXT, url TEXT, published TEXT)""")
    c.execute("CREATE TABLE cirt (url TEXT, kind TEXT, title TEXT, published TEXT, summary TEXT)")
    c.execute("""CREATE TABLE news (id INTEGER PRIMARY KEY, source TEXT, title TEXT,
                 link TEXT, published TEXT, summary TEXT)""")
    return c


def test_parse_date_formats():
    assert ws.parse_date("2026-12-01") == date(2026, 12, 1)
    assert ws.parse_date("2026-12-01 10:00:00") == date(2026, 12, 1)
    assert ws.parse_date("Tue, 01 Dec 2026 10:00:00 +0000") == date(2026, 12, 1)
    assert ws.parse_date("") is None
    assert ws.parse_date("garbage") is None


def test_delta_text():
    assert "+2 vs last week" in ws.delta(5, 3)
    assert "-1 vs last week" in ws.delta(2, 3)
    assert ws.delta(0, 0) == "0"


def test_empty_database_still_builds(conn):
    text = ws.build_weekly(conn, TODAY)
    assert "Weekly Threat Summary" in text
    assert "CISA KEV additions: 0" in text


def test_missing_tables_do_not_crash():
    text = ws.build_weekly(sqlite3.connect(":memory:"), TODAY)
    assert "Overview" in text


def test_counts_and_comparison(conn):
    conn.executemany("INSERT INTO kev VALUES (?,?,?,?,?,?,?,?,?)", [
        ("CVE-1", "A", "X", "", "2026-12-02", "", "", "", "Known"),
        ("CVE-2", "B", "Y", "", "2026-12-03", "", "", "", "Unknown"),
        ("CVE-3", "C", "Z", "", "2026-11-25", "", "", "", "Unknown"),  # previous week
        ("CVE-4", "D", "W", "", "2026-10-01", "", "", "", "Unknown"),  # too old
    ])
    text = ws.build_weekly(conn, TODAY)
    assert "CISA KEV additions: 2 (+1 vs last week)" in text
    assert "CVE-1: A X [ransomware]" in text
    assert "CVE-4" not in text
    assert "used in ransomware: 1" in text


def test_nvd_only_critical_listed_by_score(conn):
    conn.executemany("INSERT INTO cve_nvd VALUES (?,?,?,?,?)", [
        ("CVE-10", "2026-12-01T10:00:00.000", "CRITICAL", 9.1, ""),
        ("CVE-11", "2026-12-01T10:00:00.000", "CRITICAL", 10.0, ""),
        ("CVE-12", "2026-12-01T10:00:00.000", "HIGH", 8.0, ""),
    ])
    text = ws.build_weekly(conn, TODAY)
    assert text.index("CVE-11") < text.index("CVE-10")
    assert "CVE-12" not in text


def test_news_priority_and_exploitdb_excluded(conn):
    conn.executemany("INSERT INTO news (source,title,link,published,summary) VALUES (?,?,?,?,?)", [
        ("BleepingComputer", "Zero-day exploited in VPN", "https://a", "2026-12-02", ""),
        ("BleepingComputer", "Nice weekend reading", "https://b", "2026-12-02", ""),
        ("Exploit-DB", "Plugin RCE exploit", "https://c", "2026-12-02", ""),
    ])
    text = ws.build_weekly(conn, TODAY)
    assert "[CRITICAL] Zero-day exploited in VPN" in text
    assert "Nice weekend reading" not in text
    assert "Plugin RCE" not in text
    assert "of 2 articles" in text


def test_cirt_listed(conn):
    conn.execute("INSERT INTO cirt VALUES (?,?,?,?,?)",
                 ("https://cirt.gov.bd/advisories/x", "Advisory", "SideWinder APT", "2026-12-01 14:30:00", ""))
    text = ws.build_weekly(conn, TODAY)
    assert "[Advisory] SideWinder APT" in text