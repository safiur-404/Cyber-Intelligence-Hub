"""Weekly Threat Summary: last 7 days compared with the 7 days before.

    python reports/weekly_summary.py          send to Telegram
    python reports/weekly_summary.py print    print only (for testing)
"""
import os
import sqlite3
import sys
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
sys.path.insert(0, os.path.dirname(__file__))
from threat_filter import classify  # noqa: E402

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hub.db")


def parse_date(text):
    """Parse RSS, ISO or plain dates into a naive UTC date. Returns None if unknown."""
    if not text:
        return None
    try:
        d = parsedate_to_datetime(text)
    except Exception:
        try:
            d = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except Exception:
            return None
    if d.tzinfo:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return d.date()


def in_range(text, start, end):
    d = parse_date(text)
    return d is not None and start <= d <= end


def rows(conn, sql, params=()):
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        return []  # table does not exist yet


def delta(current, previous):
    diff = current - previous
    return f"{current} ({'+' if diff > 0 else ''}{diff} vs last week)" if previous or current else "0"


def build_weekly(conn, today=None):
    today = today or datetime.now(timezone.utc).date()
    cur_start, cur_end = today - timedelta(days=6), today
    prev_start, prev_end = today - timedelta(days=13), today - timedelta(days=7)

    def split(table_rows, date_index):
        cur = [r for r in table_rows if in_range(r[date_index], cur_start, cur_end)]
        prev = [r for r in table_rows if in_range(r[date_index], prev_start, prev_end)]
        return cur, prev

    kev_all = rows(conn, "SELECT cve_id, vendor, product, date_added, ransomware_use FROM kev")
    kev, kev_prev = split(kev_all, 3)

    nvd_all = rows(conn, "SELECT cve_id, published, severity, score, description FROM cve_nvd "
                         "WHERE severity IN ('CRITICAL','HIGH')")
    nvd, nvd_prev = split(nvd_all, 1)
    nvd_crit = [r for r in nvd if r[2] == "CRITICAL"]
    nvd_crit_prev = [r for r in nvd_prev if r[2] == "CRITICAL"]

    gh_all = rows(conn, "SELECT ghsa_id, published, severity, summary FROM ghsa WHERE severity='CRITICAL'")
    gh, gh_prev = split(gh_all, 1)

    cirt_all = rows(conn, "SELECT kind, published, title, url FROM cirt")
    cirt, cirt_prev = split(cirt_all, 1)

    news_all = rows(conn, "SELECT source, published, title, link, summary FROM news "
                          "WHERE source != 'Exploit-DB' ORDER BY id DESC")
    news, news_prev = split(news_all, 1)
    flagged = [(classify(r[2], r[4] or ""), r) for r in news]
    flagged = [(c, r) for c, r in flagged if c]
    flagged_prev = [r for r in news_prev if classify(r[2], r[4] or "")]

    ransomware = [r for r in kev if r[4] == "Known"]
    out = [f"Weekly Threat Summary: {cur_start:%d %b} to {cur_end:%d %b %Y}", "",
           "Overview",
           f"- CISA KEV additions: {delta(len(kev), len(kev_prev))}",
           f"- Critical CVEs (NVD): {delta(len(nvd_crit), len(nvd_crit_prev))}",
           f"- Critical GitHub advisories: {delta(len(gh), len(gh_prev))}",
           f"- Priority news: {delta(len(flagged), len(flagged_prev))} of {len(news)} articles",
           f"- Bangladesh CIRT publications: {delta(len(cirt), len(cirt_prev))}"]
    if ransomware:
        out.append(f"- KEV entries used in ransomware: {len(ransomware)}")

    if kev:
        out += ["", "Newly exploited vulnerabilities (CISA KEV)"]
        for cve, vendor, product, added, ransom in sorted(kev, key=lambda r: r[3], reverse=True)[:5]:
            tag = " [ransomware]" if ransom == "Known" else ""
            out.append(f"- {cve}: {vendor} {product}{tag}")
        if len(kev) > 5:
            out.append(f"  ...and {len(kev) - 5} more")

    if nvd_crit:
        out += ["", "Highest-scoring new CVEs (NVD)"]
        for cve, _, _, score, _ in sorted(nvd_crit, key=lambda r: r[3] or 0, reverse=True)[:5]:
            out.append(f"- {cve} (CVSS {score})")

    if flagged:
        out += ["", "Top priority news"]
        order = {"CRITICAL": 0, "HIGH": 1}
        per_source, picked = {}, 0
        for (level, category), r in sorted(flagged, key=lambda x: order[x[0][0]]):
            if per_source.get(r[0], 0) >= 2 or picked >= 5:
                continue
            per_source[r[0]] = per_source.get(r[0], 0) + 1
            picked += 1
            out += [f"- [{level}] {r[2]}", f"  {r[0]} | {r[3]}"]

    if cirt:
        out += ["", "Bangladesh CIRT"]
        for kind, published, title, url in sorted(cirt, key=lambda r: r[1] or "", reverse=True)[:5]:
            out += [f"- [{kind}] {title}", f"  {url}"]

    out += ["", "Counts come from this hub's own database. Verify details at the source."]
    return "\n".join(out)


def run(send_message=True):
    conn = sqlite3.connect(DB)
    try:
        text = build_weekly(conn)
    finally:
        conn.close()
    if send_message:
        from daily_digest import send_long
        send_long(text)
        print("Weekly summary sent")
    return text


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "print":
        print(run(send_message=False))
    else:
        run()