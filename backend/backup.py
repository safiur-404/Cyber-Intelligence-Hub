"""hub.db-র দৈনিক backup: backups/hub-YYYY-MM-DD.db, সর্বশেষ ৭টা রাখে।
SQLite-এর নিজস্ব backup পদ্ধতি, তাই scheduler চলা অবস্থাতেও নিরাপদ।"""
import os
import glob
import sqlite3
from datetime import datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DB = os.path.join(ROOT, "hub.db")
BACKUP_DIR = os.path.join(ROOT, "backups")
KEEP = 7


def run():
    if not os.path.exists(DB):
        print("Backup: hub.db পাওয়া যায়নি")
        return
    os.makedirs(BACKUP_DIR, exist_ok=True)
    name = os.path.join(BACKUP_DIR, f"hub-{datetime.now():%Y-%m-%d}.db")
    tmp = name + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)

    src = sqlite3.connect(DB, timeout=30)
    dst = sqlite3.connect(tmp)
    try:
        src.backup(dst)
        ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        dst.close()
        src.close()
    if ok != "ok":
        os.remove(tmp)
        print("Backup ব্যর্থ: integrity check পাশ করেনি:", ok)
        return
    os.replace(tmp, name)  # সফল হলে তবেই আজকের backup বদলায়

    for old in sorted(glob.glob(os.path.join(BACKUP_DIR, "hub-*.db")))[:-KEEP]:
        os.remove(old)
    size = os.path.getsize(name) / 1024 / 1024
    print(f"Backup সম্পন্ন: {os.path.basename(name)} ({size:.2f} MB)")


if __name__ == "__main__":
    run()