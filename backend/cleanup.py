"""Each item is deleted 30 days after the date it was added to the database.
The date of addition is stored in a separate `first_seen` table, so no changes to any collectors are required.
Data related to KEV and alerts (i.e., `alerts_sent`, `gh_seen`, and `gh_releases`) is intentionally not deleted."""
import os
import sqlite3
from datetime import datetime, timedelta, timezone

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hub.db")
DAYS = 30

# (A column in a table to identify each row)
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
            # The "first seen" time for new rows is set to the current time.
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
            # Old records for the deleted row are also cleared.
            conn.execute(
                f"DELETE FROM first_seen WHERE tbl=? AND key NOT IN "
                f"(SELECT CAST({col} AS TEXT) FROM {tbl})", (tbl,))
        except sqlite3.OperationalError:
            continue  # The table is not ready yet.
        deleted_total += cur.rowcount
        print(f"Cleanup: {tbl} from {cur.rowcount}It has been wiped.")

    conn.commit()
    if deleted_total:
        try:
            conn.execute("VACUUM")  # returns the free space in a file
        except sqlite3.OperationalError as e:
            print("VACUUM has been avoided:", e)
    conn.close()
    print(f"Cleanup complete: Total {deleted_total}It has been wiped.({DAYS} A day old)")


if __name__ == "__main__":
    run()