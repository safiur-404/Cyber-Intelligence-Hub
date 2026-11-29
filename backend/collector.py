import sqlite3
import feedparser

FEEDS = {
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "Google Cloud Threat Intel": "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/",
    "SANS ISC": "https://isc.sans.edu/rssfeed.xml",
    "Cisco Talos": "https://blog.talosintelligence.com/rss/",
    "Unit 42": "https://unit42.paloaltonetworks.com/feed/",
    "The DFIR Report": "https://thedfirreport.com/feed/",
    "Project Zero": "https://googleprojectzero.blogspot.com/feeds/posts/default",
    "Exploit-DB": "https://www.exploit-db.com/rss.xml",
}
def init_db():
    conn = sqlite3.connect("hub.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS news (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT, title TEXT, link TEXT UNIQUE,
        published TEXT, summary TEXT)""")
    conn.commit()
    return conn

def collect():
    conn = init_db()
    new_count = 0
    for source, url in FEEDS.items():
        feed = feedparser.parse(url)
        for e in feed.entries:
            try:
                conn.execute(
                    "INSERT INTO news (source,title,link,published,summary) VALUES (?,?,?,?,?)",
                    (source, e.title, e.link, e.get("published", ""), e.get("summary", "")))
                new_count += 1
            except sqlite3.IntegrityError:
                pass  # already saved
    conn.commit()
    print(f"{new_count} new articles saved")

if __name__ == "__main__":
    collect()