"""GitHub project: সাপ্তাহিক জনপ্রিয় তালিকা ও বাছাই করা tool-এর নতুন release।
শুধু নাম, বিবরণ ও link দেখায়; কোনো code download বা run করে না।"""
import sys
import time
import sqlite3
import requests
from datetime import datetime, timedelta, timezone
from telegram_bot import send

API = "https://api.github.com"
HEADERS = {"Accept": "application/vnd.github+json",
           "User-Agent": "cyber-intelligence-hub"}

# (শিরোনাম, search শর্ত, কত দিনের মধ্যে তৈরি) — ইচ্ছেমতো বদলাও
SECTIONS = [
    ("🔐 Cyber Security (গত ১৪ দিন)", "topic:cybersecurity", 14),
    ("🎯 Red Team (গত ৩০ দিন)", "topic:red-team", 30),
    ("🤖 AI (গত ৩০ দিন)", "topic:ai", 30),
    ("🧠 Machine Learning (গত ৩০ দিন)", "topic:machine-learning", 30),
    ("💻 Developer Tools (গত ৩০ দিন)", "topic:developer-tools", 30),
]
PER_SECTION = 5

# যে tool-গুলোর নতুন release জানতে চাও (owner/repo)
WATCH = [
    "projectdiscovery/nuclei",
    "SigmaHQ/sigma",
    "zaproxy/zaproxy",
    "SpecterOps/BloodHound",
    "VirusTotal/yara-x",
    "NationalSecurityAgency/ghidra",
    "ollama/ollama",
]


def init_db():
    conn = sqlite3.connect("hub.db")
    conn.execute("CREATE TABLE IF NOT EXISTS gh_seen (repo TEXT PRIMARY KEY)")
    conn.execute("CREATE TABLE IF NOT EXISTS gh_releases (repo TEXT PRIMARY KEY, tag TEXT)")
    conn.execute("""CREATE TABLE IF NOT EXISTS gh_projects (
        repo TEXT PRIMARY KEY, section TEXT, description TEXT,
        stars INTEGER, url TEXT, sent_at TEXT)""")
    conn.commit()
    return conn


def get(path, params=None):
    for attempt in range(2):
        r = requests.get(API + path, params=params, headers=HEADERS, timeout=30)
        if (r.status_code in (403, 429) and attempt == 0
                and "rate limit" in r.text.lower()):
            reset = int(r.headers.get("X-RateLimit-Reset", 0))
            wait = max(5, min(reset - int(time.time()) + 2, 70))
            print(f"Rate limit: {wait} সেকেন্ড অপেক্ষা করে আবার চেষ্টা...")
            time.sleep(wait)
            continue
        r.raise_for_status()
        return r.json()


def search(query, days):
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    return get("/search/repositories", {
        "q": f"{query} created:>={since}",
        "sort": "stars", "order": "desc", "per_page": 30})["items"]


def build_report(conn):
    """আগে পাঠানো হয়নি এমন repository দিয়ে (অংশগুলো, repo নাম) বানায়।"""
    seen = {r[0] for r in conn.execute("SELECT repo FROM gh_seen")}
    blocks, picked, details = [], [], []
    for heading, query, days in SECTIONS:
        try:
            items = search(query, days)
        except Exception as e:
            print(f"GitHub search error ({query}):", e)
            continue
        lines = [heading]
        for repo in items:
            name = repo["full_name"]
            if name in seen:
                continue
            seen.add(name)
            picked.append(name)
            desc = (repo.get("description") or "বিবরণ নেই")[:100]
            details.append((name, heading, desc, repo["stargazers_count"],
                            repo["html_url"], datetime.now(timezone.utc).isoformat()))
            lines.append(f"• {name} ⭐{repo['stargazers_count']}\n  {desc}\n  {repo['html_url']}")
            if len(lines) > PER_SECTION:
                break
        if len(lines) > 1:
            blocks.append("\n".join(lines))
        time.sleep(20)  # search API-র সীমা: মিনিটে ১০টা request
    return blocks, picked, details


def messages(blocks):
    head = ("🐙 সাপ্তাহিক GitHub Projects\n"
            "⚠️ যাচাই করা হয়নি। Code না পড়ে কিছু চালাবে না।")
    out, part = [], head
    for block in blocks:
        if len(part) + len(block) + 2 > 3800:
            out.append(part)
            part = block
        else:
            part += "\n\n" + block
    out.append(part)
    return out


def weekly_projects(preview=False):
    conn = init_db()
    blocks, picked, details = build_report(conn)
    if not blocks:
        print("GitHub projects: নতুন কিছু পাওয়া যায়নি")
        return
    for text in messages(blocks):
        print(text) if preview else send(text)
    if not preview:  # পাঠানো সফল হলে তবেই মনে রাখবে
        conn.executemany("INSERT OR IGNORE INTO gh_seen VALUES (?)",
                         [(n,) for n in picked])
        conn.executemany("INSERT OR REPLACE INTO gh_projects VALUES (?,?,?,?,?,?)",
                        details)
        conn.commit()
        print(f"GitHub projects: {len(picked)}টি পাঠানো হয়েছে")


def check_releases():
    conn = init_db()
    sent = 0
    for repo in WATCH:
        try:
            rel = get(f"/repos/{repo}/releases/latest")
        except Exception as e:
            print(f"Release error ({repo}):", e)
            continue
        old = conn.execute("SELECT tag FROM gh_releases WHERE repo=?", (repo,)).fetchone()
        if old and old[0] == rel["tag_name"]:
            continue
        if old:  # প্রথমবার শুধু baseline, message যায় না
            send(f"🆕 নতুন Release: {repo}\n"
                 f"Version: {rel['tag_name']}\n"
                 f"Published: {rel.get('published_at', '')}\n"
                 f"Link: {rel['html_url']}")
            sent += 1
        conn.execute("INSERT OR REPLACE INTO gh_releases VALUES (?,?)",
                     (repo, rel["tag_name"]))
        conn.commit()
    print(f"{sent} release alerts sent")


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "preview"
    if arg == "send":
        weekly_projects()
    elif arg == "releases":
        check_releases()
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        weekly_projects(preview=True)