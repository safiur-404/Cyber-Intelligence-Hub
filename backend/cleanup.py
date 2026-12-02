"""প্রতিটা item যেদিন database-এ যোগ হয়, তার ৩০ দিন পরে মুছে ফেলে।
যোগ হওয়ার তারিখ আলাদা first_seen table-এ রাখে, তাই কোনো collector বদলাতে হয় না।
KEV ও alert-এর হিসাব (alerts_sent, gh_seen, gh_releases) ইচ্ছে করেই মোছা হয় না।"""
import os
import sqlite3
from datetime import datetime, timedelta, timezone

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hub.db")
DAYS = 30

# (table, প্রতিটা row চেনার column)
TABLES = [
    ("news", "id"),
    ("cve_nvd", "cve_id"),
    ("cirt", "url"),
    ("ghsa", "ghsa_id"),
    ("gh_projects", "repo"),
]


def run():
    conn = sqlite3.connect(DB, timeout=30)
    conn.execute("""CREATE TABLE IF NOT EXISTS first_seen (
        tbl TEXT, key TEXT, seen_at TEXT, PRIMARY KEY (tbl, key))""")
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=DAYS)).isoformat()
    deleted_total = 0

    for tbl, col in TABLES:
        try:
            # নতুন row-গুলোর "প্রথম দেখার" সময় আজকের সময় ধরা হয়
            conn.execute(
                f"INSERT OR IGNORE INTO first_seen "
                f"SELECT ?, CAST({col} AS TEXT), ? FROM {tbl}",
                (tbl, now.isoformat()))
            old_keys = ("SELECT key FROM first_seen WHERE tbl=? AND seen_at<?")
            cur = conn.execute(
                f"DELETE FROM {tbl} WHERE CAST({col} AS TEXT) IN ({old_keys})",
                (tbl, cutoff))
            conn.execute("DELETE FROM first_seen WHERE tbl=? AND seen_at<?",
                         (tbl, cutoff))
            # মুছে যাওয়া row-এর পুরনো হিসাবও পরিষ্কার
            conn.execute(
                f"DELETE FROM first_seen WHERE tbl=? AND key NOT IN "
                f"(SELECT CAST({col} AS TEXT) FROM {tbl})", (tbl,))
        except sqlite3.OperationalError:
            continue  # table এখনো তৈরি হয়নি
        deleted_total += cur.rowcount
        print(f"Cleanup: {tbl} থেকে {cur.rowcount}টি মোছা হয়েছে")

    conn.commit()
    if deleted_total:
        try:
            conn.execute("VACUUM")  # file-এর ফাঁকা জায়গা ফেরত দেয়
        except sqlite3.OperationalError as e:
            print("VACUUM এড়ানো হয়েছে:", e)
    conn.close()
    print(f"Cleanup শেষ: মোট {deleted_total}টি মোছা হয়েছে ({DAYS} দিনের পুরনো)")


if __name__ == "__main__":
    run()