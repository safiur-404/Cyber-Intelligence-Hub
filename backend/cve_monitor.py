import sqlite3
import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

def init_db():
    conn = sqlite3.connect("hub.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS kev (
        cve_id TEXT PRIMARY KEY,
        vendor TEXT, product TEXT, name TEXT,
        date_added TEXT, description TEXT,
        required_action TEXT, due_date TEXT,
        ransomware_use TEXT)""")
    conn.commit()
    return conn

def collect_kev():
    conn = init_db()
    resp = requests.get(KEV_URL, timeout=30)
    resp.raise_for_status()
    data = resp.json()

    new_count = 0
    for v in data["vulnerabilities"]:
        try:
            conn.execute(
                "INSERT INTO kev VALUES (?,?,?,?,?,?,?,?,?)",
                (v["cveID"], v["vendorProject"], v["product"],
                 v["vulnerabilityName"], v["dateAdded"],
                 v["shortDescription"], v["requiredAction"],
                 v["dueDate"], v.get("knownRansomwareCampaignUse", "")))
            new_count += 1
        except sqlite3.IntegrityError:
            pass  # It is already saved.
    conn.commit()
    print(f"{new_count} new KEV entries saved")

if __name__ == "__main__":
    collect_kev()