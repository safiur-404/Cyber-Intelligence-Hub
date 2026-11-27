import os
import sys
import sqlite3
import requests
from dotenv import load_dotenv

load_dotenv()
TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

def send(text):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    r = requests.post(url, data={
        "chat_id": CHAT_ID,
        "text": text,
        "disable_web_page_preview": True,
    }, timeout=30)
    r.raise_for_status()

def alert_new_kev():
    conn = sqlite3.connect("hub.db")
    conn.execute("CREATE TABLE IF NOT EXISTS alerts_sent (item_id TEXT PRIMARY KEY)")

    already = conn.execute("SELECT COUNT(*) FROM alerts_sent").fetchone()[0]
    if already == 0:
        # প্রথমবার: পুরনো ১৮০০+ entry-র alert পাঠাবে না, শুধু চিহ্নিত করে রাখবে
        conn.execute("INSERT OR IGNORE INTO alerts_sent SELECT cve_id FROM kev")
        conn.commit()
        print("Baseline set. এখন থেকে শুধু নতুন KEV-এর alert যাবে।")
        return

    rows = conn.execute("""SELECT cve_id, vendor, product, name, date_added,
                                  ransomware_use, required_action
                           FROM kev
                           WHERE cve_id NOT IN (SELECT item_id FROM alerts_sent)
                           LIMIT 20""").fetchall()
    for cve, vendor, product, name, added, ransom, action in rows:
        msg = (f"🚨 CISA KEV: {cve}\n"
               f"{vendor} {product}\n"
               f"{name}\n"
               f"Added: {added}\n"
               f"Ransomware use: {ransom}\n"
               f"Action: {action[:300]}\n"
               f"https://nvd.nist.gov/vuln/detail/{cve}")
        send(msg)
        conn.execute("INSERT INTO alerts_sent VALUES (?)", (cve,))
        conn.commit()
    print(f"{len(rows)} alerts sent")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        send("✅ Cyber Intelligence Hub bot কাজ করছে!")
        print("Test message sent")
    else:
        alert_new_kev()
    