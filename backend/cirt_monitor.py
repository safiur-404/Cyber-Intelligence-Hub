import re
import sqlite3
import requests
from datetime import datetime
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

BASE = "https://cirt.gov.bd"
SECTIONS = {"Advisory": "/advisories", "Alert": "/alerts"}
DATE_RE = re.compile(r"\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2}")
HEADERS = {"User-Agent": "Mozilla/5.0 (personal cybersecurity learning project)"}


def init_db():
    conn = sqlite3.connect("hub.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS cirt (
        url TEXT PRIMARY KEY,
        kind TEXT, title TEXT, published TEXT, summary TEXT)""")
    conn.commit()
    return conn


def to_iso(date_text):
    try:
        return datetime.strptime(date_text, "%d-%b-%Y %H:%M:%S").strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ""


def scrape_section(kind, path):
    resp = requests.get(BASE + path, headers=HEADERS, timeout=30)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")

    items, seen = [], set()
    for a in soup.find_all("a", href=True):
        href = urljoin(BASE, a["href"])
        parsed = urlparse(href)
        # শুধু /advisories/<নাম> ধরনের লিংক; পেজ নম্বর (?page=) বা মূল পেজ নয়
        if not parsed.path.startswith(path + "/") or parsed.query:
            continue
        title = a.get_text(" ", strip=True)
        if not title or title.lower() == "read details" or href in seen:
            continue

        # এই লিংকটা যে card-এর ভেতরে, সেটা খুঁজে বের করো (তারিখ যেখানে আছে)
        node = a
        for _ in range(6):
            node = node.parent
            if node is None or DATE_RE.search(node.get_text(" ")):
                break
        if node is None:
            continue
        text = node.get_text(" ", strip=True)
        dates = DATE_RE.findall(text)
        if len(dates) != 1:
            continue  # একাধিক তারিখ মানে container অনেক বড়, এটা ঠিক card নয়

        summary = text.replace(title, "").replace(dates[0], "")
        summary = summary.replace("Read Details", "").strip()
        seen.add(href)
        items.append((href, kind, title, to_iso(dates[0]), summary))
    return items


def collect_cirt():
    conn = init_db()
    new_count = 0
    for kind, path in SECTIONS.items():
        try:
            items = scrape_section(kind, path)
        except Exception as e:
            print(f"CIRT {kind} error:", e)
            continue
        if not items:
            print(f"সতর্কতা: CIRT {kind} পেজ থেকে কিছু পাওয়া যায়নি (পেজের গঠন বদলে থাকতে পারে)")
        for item in items:
            try:
                conn.execute("INSERT INTO cirt VALUES (?,?,?,?,?)", item)
                new_count += 1
            except sqlite3.IntegrityError:
                pass
    conn.commit()
    print(f"{new_count} new CIRT items saved")


if __name__ == "__main__":
    collect_cirt()