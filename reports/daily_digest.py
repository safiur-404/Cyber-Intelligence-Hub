import os
import sys
import sqlite3
from datetime import datetime

# to import files from the backend folder
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from telegram_bot import send
from threat_filter import classify

DB = "hub.db"
LIMIT = 3800  # Telegram limit is 4096 characters


def get_state(conn, key, default="0"):
    row = conn.execute("SELECT value FROM digest_state WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_state(conn, key, value):
    conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)", (key, str(value)))


def send_long(text):
    """It breaks long messages into multiple parts before sending them."""
    part = ""
    for line in text.split("\n"):
        if len(part) + len(line) + 1 > LIMIT:
            send(part)
            part = ""
        part += line + "\n"
    if part.strip():
        send(part)


def build_digest():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS digest_state (key TEXT PRIMARY KEY, value TEXT)")

    last_id = int(get_state(conn, "last_news_id"))
    rows = conn.execute(
        "SELECT id, source, title, link, summary FROM news WHERE id > ?",
        (last_id,)).fetchall()

    # Sort by priority: CRITICAL > HIGH > others, then newest first
    weight = {"CRITICAL": 2, "HIGH": 1}
    scored = []
    for nid, source, title, link, summary in rows:
        res = classify(title, summary)
        scored.append((weight.get(res[0], 0) if res else 0, nid, source, title, link, res))
    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    per_source = {}
    top = []
    for item in scored:
        src = item[2]
        if per_source.get(src, 0) >= 3:
            continue
        per_source[src] = per_source.get(src, 0) + 1
        top.append(item)
        if len(top) == 10:
            break

    kev = conn.execute("""SELECT cve_id, vendor, product, ransomware_use FROM kev
                          WHERE date_added >= date('now','-1 day')
                          ORDER BY date_added DESC LIMIT 15""").fetchall()

    today = datetime.now().strftime("%d %B %Y")
    out = [f"📋 Daily Cybersecurity Digest — {today}", ""]

    out.append(f"📰 Top {len(top)} News (New article: {len(rows)})")
    for i, (_, _, source, title, link, res) in enumerate(top, 1):
        tag = f" [{res[0]}]" if res else ""
        out.append(f"{i}. {title}{tag}")
        out.append(f"   {source} — {link}")
    if not top:
        out.append("No new article has appeared today.")
    try:
        cves = conn.execute("""SELECT cve_id, severity, score FROM cve_nvd
                               WHERE published >= date('now','-1 day')
                               AND severity IN ('CRITICAL','HIGH')
                               ORDER BY score DESC LIMIT 10""").fetchall()
    except sqlite3.OperationalError:
        cves = []
    try:
        ghsa = conn.execute("""SELECT severity, summary, url FROM ghsa
                               WHERE published >= date('now','-1 day')
                               ORDER BY severity, published DESC LIMIT 5""").fetchall()
    except sqlite3.OperationalError:
        ghsa = []
    out.append("")
    out.append(f"🐙 GitHub Security Advisories (The last 24 hours): {len(ghsa)}It is being shown")
    for severity, summary, url in ghsa:
        out.append(f"• [{severity}] {summary}")
        out.append(f"  {url}")
    out.append("")
    out.append(f"🔎 The last 24 hours Critical/High CVE (NVD): {len(cves)}It is being shown")
    for cve_id, sev, score in cves:
        out.append(f"• {cve_id} — {sev} (CVSS {score})")

    out.append("")
    out.append(f"🛡️ Added to CISA KEV in the last 24 hours: {len(kev)}")
    for cve, vendor, product, ransom in kev:
        extra = " (used in ransomware)" if ransom == "Known" else ""
        out.append(f"• {cve} — {vendor} {product}{extra}")

    out.append("")
    try:
        bd = conn.execute("""SELECT kind, published, title, url FROM cirt
                             WHERE published >= date('now','-7 day')
                             ORDER BY published DESC LIMIT 5""").fetchall()
    except sqlite3.OperationalError:
        bd = []
    out.append(f"🇧🇩 Bangladesh CIRT (last 7 days): {len(bd)}")
    for kind, published, title, url in bd:
        out.append(f"• [{kind}] {title}")
        out.append(f"  {published[:10]} — {url}")

    # The state will change only after a successful send; therefore, the news will not be lost if the send operation fails.
    return conn, "\n".join(out), (max(r[0] for r in rows) if rows else last_id)


def run():
    conn, text, new_last_id = build_digest()
    send_long(text)
    set_state(conn, "last_news_id", new_last_id)
    conn.commit()
    print("Daily digest sent")


if __name__ == "__main__":
    run()