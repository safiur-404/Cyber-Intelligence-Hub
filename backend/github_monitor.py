"""Collection of and alerts for GitHub Security Advisories (Critical/High)."""
import sqlite3
import requests
from telegram_bot import send, format_alert

API_URL = "https://api.github.com/advisories"
HEADERS = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "cyber-intelligence-hub",
}
MAX_ALERTS = 10  # Maximum alert in every cycle


def init_db():
    conn = sqlite3.connect("hub.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS ghsa (
        ghsa_id TEXT PRIMARY KEY, cve_id TEXT, severity TEXT,
        summary TEXT, packages TEXT, url TEXT, published TEXT)""")
    conn.execute("CREATE TABLE IF NOT EXISTS alerts_sent (item_id TEXT PRIMARY KEY)")
    conn.commit()
    return conn


def package_names(advisory):
    names = []
    for v in advisory.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        if pkg.get("name"):
            name = f"{pkg.get('ecosystem', '?')}: {pkg['name']}"
            if name not in names:
                names.append(name)
    return ", ".join(names[:3])


def fetch(severity):
    params = {"type": "reviewed", "severity": severity,
              "sort": "published", "direction": "desc", "per_page": 100}
    r = requests.get(API_URL, params=params, headers=HEADERS, timeout=30)
    r.raise_for_status()
    return r.json()


def collect_ghsa():
    # Save only if both requests are successful, to ensure the baseline isn't created using incomplete data.
    advisories = fetch("critical") + fetch("high")
    conn = init_db()
    new_count = 0
    for a in advisories:
        if a.get("withdrawn_at"):
            continue
        cur = conn.execute(
            "INSERT OR IGNORE INTO ghsa VALUES (?,?,?,?,?,?,?)",
            (a["ghsa_id"], a.get("cve_id") or "", a["severity"].upper(),
             a.get("summary") or "", package_names(a),
             a["html_url"], a.get("published_at") or ""))
        new_count += cur.rowcount
    conn.commit()
    conn.close()
    print(f"GitHub: {new_count} new advisories saved")


def mark_sent(conn, item_id):
    conn.execute("INSERT OR IGNORE INTO alerts_sent VALUES (?)", (item_id,))


def alert_new_ghsa():
    conn = init_db()
    baseline = conn.execute(
        "SELECT 1 FROM alerts_sent WHERE item_id='ghsa:__baseline__'").fetchone()
    if not baseline:
        if not conn.execute("SELECT 1 FROM ghsa").fetchone():
            print("GitHub: No data yet; baseline to be added later.")
            return
        conn.execute("INSERT OR IGNORE INTO alerts_sent "
                     "SELECT 'ghsa:' || ghsa_id FROM ghsa")
        mark_sent(conn, "ghsa:__baseline__")
        conn.commit()
        print("GitHub baseline set.")
        return

    rows = conn.execute("""SELECT ghsa_id, cve_id, severity, summary,
                                  packages, url, published
                           FROM ghsa
                           WHERE 'ghsa:' || ghsa_id NOT IN
                                 (SELECT item_id FROM alerts_sent)
                           ORDER BY published DESC""").fetchall()
    sent = 0
    for ghsa_id, cve_id, severity, summary, packages, url, published in rows:
        # 'High' only in the digest. Not included again if an alert has already been sent via KEV or NVD.
        duplicate = cve_id and conn.execute(
            """SELECT 1 FROM alerts_sent WHERE item_id IN (?, ?)""",
            (cve_id, "nvd:" + cve_id)).fetchone()
        if severity == "CRITICAL" and not duplicate:
            if sent >= MAX_ALERTS:
                continue  # The rest, next time.
            send(format_alert(
                "CRITICAL", summary,
                [("Advisory", ghsa_id), ("CVE", cve_id or "Not yet"),
                 ("Affected", packages or "Unknown"),
                 ("Category", "Open Source Vulnerability"),
                 ("Source", "GitHub Security Advisories")],
                url, published))
            sent += 1
            if cve_id:
                mark_sent(conn, "nvd:" + cve_id)  # To block the same alert from NVD later
        mark_sent(conn, "ghsa:" + ghsa_id)
        conn.commit()
    print(f"{sent} GitHub alerts sent")


if __name__ == "__main__":
    collect_ghsa()
    print("(The alert is sent from the scheduler.)")