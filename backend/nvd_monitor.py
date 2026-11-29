import os
import time
import sqlite3
import requests
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv

load_dotenv()
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY = os.getenv("NVD_API_KEY")  # ঐচ্ছিক, থাকলে rate limit বেশি পাওয়া যায)
SEVERITIES = ["CRITICAL", "HIGH"]


def init_db():
    conn = sqlite3.connect("hub.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS cve_nvd (
        cve_id TEXT PRIMARY KEY, published TEXT,
        severity TEXT, score REAL, description TEXT)""")
    conn.commit()
    return conn


def best_metric(cve):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            return data.get("baseSeverity"), data.get("baseScore")
    return None, None


def english_description(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def collect_nvd(days=2):
    conn = init_db()
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {"apiKey": API_KEY} if API_KEY else {}

    new_count = 0
    for sev in SEVERITIES:
        params = {
            "pubStartDate": start.strftime(fmt),
            "pubEndDate": end.strftime(fmt),
            "cvssV3Severity": sev,
        }
        try:
            r = requests.get(NVD_URL, params=params, headers=headers, timeout=60)
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
        except Exception as e:
            print(f"NVD {sev} error:", e)
            continue

        for v in vulns:
            cve = v["cve"]
            severity, score = best_metric(cve)
            try:
                conn.execute("INSERT INTO cve_nvd VALUES (?,?,?,?,?)",
                             (cve["id"], cve.get("published", ""),
                              severity or sev, score, english_description(cve)))
                new_count += 1
            except sqlite3.IntegrityError:
                pass
        conn.commit()
        time.sleep(7)  # NVD-র rate limit মেনে চলার জন্য
    print(f"{new_count} new NVD CVEs saved")


if __name__ == "__main__":
    collect_nvd()