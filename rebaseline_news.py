import sqlite3

c = sqlite3.connect("hub.db")
c.execute("CREATE TABLE IF NOT EXISTS alerts_sent (item_id TEXT PRIMARY KEY)")
c.execute("INSERT OR IGNORE INTO alerts_sent SELECT 'news:' || link FROM news")
c.commit()
print("Total news:", c.execute("SELECT COUNT(*) FROM news").fetchone()[0])
print("From now on, you will only receive alerts for the next article.")