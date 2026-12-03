import os
import sys
import sqlite3
import requests
from dotenv import load_dotenv
from threat_filter import classify

load_dotenv()
TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
NO_ALERT_SOURCES = {"Exploit-DB"}


def send(text):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    r = requests.post(url, data={
        "chat_id": CHAT_ID,
        "text": text,
        "disable_web_page_preview": True,
    }, timeout=30)
    r.raise_for_status()


def format_alert(level, heading, fields, link, published):
    lines = [f"Type:  {level}", "Cyber Intelligence Alert", heading, ""]
    for k, v in fields:
        lines.append(f"{k}: {v}")
    lines.append("Status: Verification required")
    lines.append(f"Published: {published}")
    lines.append(f"Link: {link}")
    return "\n".join(lines)


def alert_new_kev():
    conn = sqlite3.connect("hub.db")
    conn.execute("CREATE TABLE IF NOT EXISTS alerts_sent (item_id TEXT PRIMARY KEY)")

    already = conn.execute(
        "SELECT COUNT(*) FROM alerts_sent WHERE item_id LIKE 'CVE-%'").fetchone()[0]
    if already == 0:
        conn.execute("INSERT OR IGNORE INTO alerts_sent SELECT cve_id FROM kev")
        conn.commit()
        print("KEV baseline set.")
        return

    rows = conn.execute("""SELECT cve_id, vendor, product, name, date_added,
                                  ransomware_use
                           FROM kev
                           WHERE cve_id NOT IN (SELECT item_id FROM alerts_sent)
                           LIMIT 20""").fetchall()
    for cve, vendor, product, name, added, ransom in rows:
        level = "CRITICAL"
        msg = format_alert(
            level, "New Actively Exploited Vulnerability (CISA KEV)",
            [("CVE", cve),
             ("Affected", f"{vendor} {product}"),
             ("Category", name),
             ("Severity", "Actively exploited (CISA KEV)"),
             ("Ransomware use", ransom or "Unknown"),
             ("Source", "CISA KEV")],
            f"https://nvd.nist.gov/vuln/detail/{cve}", added)
        send(msg)
        conn.execute("INSERT INTO alerts_sent VALUES (?)", (cve,))
        conn.commit()
    print(f"{len(rows)} KEV alerts sent")


def alert_priority_news():
    conn = sqlite3.connect("hub.db")
    conn.execute("CREATE TABLE IF NOT EXISTS alerts_sent (item_id TEXT PRIMARY KEY)")

    baseline = conn.execute(
        "SELECT 1 FROM alerts_sent WHERE item_id='news:__baseline__'").fetchone()
    if not baseline:
        conn.execute("INSERT OR IGNORE INTO alerts_sent "
                     "SELECT 'news:' || link FROM news")
        conn.execute("INSERT OR IGNORE INTO alerts_sent VALUES ('news:__baseline__')")
        conn.commit()
        print("News baseline set.")
        return

    rows = conn.execute("""SELECT source, title, link, published, summary FROM news
                           WHERE 'news:' || link NOT IN (SELECT item_id FROM alerts_sent)
                           ORDER BY id DESC LIMIT 200""").fetchall()
    sent = 0
    for source, title, link, published, summary in rows:
        if source in NO_ALERT_SOURCES:
            conn.execute("INSERT INTO alerts_sent VALUES (?)", ("news:" + link,))
            conn.commit()
            continue
        result = classify(title, summary)
        if result:
            if sent >= 10:
                continue  # The rest will go next time.
            level, category = result
            msg = format_alert(
                level, title,
                [("Category", category), ("Source", source)],
                link, published)
            send(msg)
            sent += 1
        conn.execute("INSERT INTO alerts_sent VALUES (?)", ("news:" + link,))
        conn.commit()
    print(f"{sent} priority news alerts sent")

def alert_new_cirt():
    conn = sqlite3.connect("hub.db")
    conn.execute("CREATE TABLE IF NOT EXISTS alerts_sent (item_id TEXT PRIMARY KEY)")
    conn.execute("""CREATE TABLE IF NOT EXISTS cirt (
        url TEXT PRIMARY KEY, kind TEXT, title TEXT, published TEXT, summary TEXT)""")

    baseline = conn.execute(
        "SELECT 1 FROM alerts_sent WHERE item_id='cirt:__baseline__'").fetchone()
    if not baseline:
        conn.execute("INSERT OR IGNORE INTO alerts_sent SELECT 'cirt:' || url FROM cirt")
        conn.execute("INSERT OR IGNORE INTO alerts_sent VALUES ('cirt:__baseline__')")
        conn.commit()
        print("CIRT baseline set.")
        return

    rows = conn.execute("""SELECT url, kind, title, published, summary FROM cirt
                           WHERE 'cirt:' || url NOT IN (SELECT item_id FROM alerts_sent)
                           ORDER BY published DESC LIMIT 10""").fetchall()
    for url, kind, title, published, summary in rows:
        res = classify(title, summary)
        level = res[0] if res else "HIGH"
        category = res[1] if res else f"BGD e-GOV CIRT {kind}"
        msg = format_alert(
            level, f"Bangladesh CIRT {kind}: {title}",
            [("Category", category), ("Source", "BGD e-GOV CIRT (Official)")],
            url, published)
        send(msg)
        conn.execute("INSERT INTO alerts_sent VALUES (?)", ("cirt:" + url,))
        conn.commit()
    print(f"{len(rows)} CIRT alerts sent")
ALERT_SEVERITIES = {"CRITICAL"}  # If you want to include 'HIGH' as well, change it to {"CRITICAL", "HIGH"}.


def alert_new_nvd():
    conn = sqlite3.connect("hub.db")
    conn.execute("CREATE TABLE IF NOT EXISTS alerts_sent (item_id TEXT PRIMARY KEY)")
    conn.execute("""CREATE TABLE IF NOT EXISTS cve_nvd (
        cve_id TEXT PRIMARY KEY, published TEXT,
        severity TEXT, score REAL, description TEXT)""")

    baseline = conn.execute(
        "SELECT 1 FROM alerts_sent WHERE item_id='nvd:__baseline__'").fetchone()
    if not baseline:
        conn.execute("INSERT OR IGNORE INTO alerts_sent SELECT 'nvd:' || cve_id FROM cve_nvd")
        conn.execute("INSERT OR IGNORE INTO alerts_sent VALUES ('nvd:__baseline__')")
        conn.commit()
        print("NVD baseline set.")
        return

    rows = conn.execute("""SELECT cve_id, published, severity, score, description
                           FROM cve_nvd
                           WHERE 'nvd:' || cve_id NOT IN (SELECT item_id FROM alerts_sent)
                           ORDER BY score DESC LIMIT 15""").fetchall()
    sent = 0
    for cve_id, published, severity, score, desc in rows:
        in_kev = conn.execute("SELECT 1 FROM kev WHERE cve_id=?", (cve_id,)).fetchone()
        # If it is in KEV, a separate alert is already triggered from there; there is no need to send it again.
        if severity in ALERT_SEVERITIES and not in_kev:
            res = classify("", desc)
            category = res[1] if res else "Vulnerability"
            msg = format_alert(
                "CRITICAL" if severity == "CRITICAL" else "HIGH",
                "New Vulnerability Detected",
                [("CVE", cve_id), ("Severity", f"{severity} (CVSS {score})"),
                 ("Category", category), ("Source", "NVD"),
                 ("Details", desc[:250])],
                f"https://nvd.nist.gov/vuln/detail/{cve_id}", published)
            send(msg)
            sent += 1
        conn.execute("INSERT INTO alerts_sent VALUES (?)", ("nvd:" + cve_id,))
        conn.commit()
    print(f"{sent} NVD alerts sent")

if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "test":
        send("✅ The Cyber ​​Intelligence Hub bot is up and running!")
    elif arg == "sample":
        send(format_alert(
            "CRITICAL", "New Vulnerability Detected",
            [("CVE", "CVE-0000-0000 (Sample)"), ("Severity", "Critical"),
             ("Category", "Remote Code Execution"), ("Source", "Official Security Advisory")],
            "https://example.com", "2026-11-30"))
    
    else:
        alert_new_kev()
        alert_priority_news()
        alert_new_cirt()
        alert_new_nvd()