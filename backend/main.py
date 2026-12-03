import os
import sys
import sqlite3
from fastapi import FastAPI, Query
from fastapi.responses import FileResponse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

sys.path.insert(0, os.path.dirname(__file__))
from threat_filter import classify
import auth

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DB = os.path.join(ROOT, "hub.db")
INDEX = os.path.join(ROOT, "dashboard", "index.html")

app = FastAPI(title="Cyber Intelligence Hub")
auth.install(app)


def query(sql, params=()):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    except sqlite3.OperationalError:
        return []  # The table is not ready yet.
    finally:
        conn.close()


def count(sql):
    rows = query(sql)
    return list(rows[0].values())[0] if rows else 0


@app.get("/")
def home():
    return FileResponse(INDEX)


@app.get("/api/stats")
def stats():
    return {
        "news": count("SELECT COUNT(*) FROM news"),
        "kev": count("SELECT COUNT(*) FROM kev"),
        "cve_critical": count("SELECT COUNT(*) FROM cve_nvd WHERE severity='CRITICAL'"),
        "cirt": count("SELECT COUNT(*) FROM cirt"),
        "ghsa_critical": count("SELECT COUNT(*) FROM ghsa WHERE severity='CRITICAL'"),
    }


@app.get("/api/sources")
def sources():
    return [r["source"] for r in query("SELECT DISTINCT source FROM news ORDER BY source")]


@app.get("/api/news")
def news(q: str = "", source: str = "", limit: int = Query(50, ge=1, le=200)):
    sql = "SELECT source, title, link, published, summary FROM news WHERE 1=1"
    params = []
    if q:
        sql += " AND (title LIKE ? OR summary LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    if source:
        sql += " AND source = ?"
        params.append(source)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    out = []
    for r in query(sql, params):
        res = classify(r["title"], r["summary"] or "")
        out.append({
            "source": r["source"], "title": r["title"], "link": r["link"],
            "published": r["published"],
            "level": res[0] if res else None,
            "category": res[1] if res else None,
        })
    return out


@app.get("/api/kev")
def kev(limit: int = Query(50, ge=1, le=200)):
    return query("""SELECT cve_id, vendor, product, name, date_added, ransomware_use
                    FROM kev ORDER BY date_added DESC LIMIT ?""", (limit,))


@app.get("/api/cve")
def cve(severity: str = "", limit: int = Query(50, ge=1, le=200)):
    sql = "SELECT cve_id, published, severity, score, description FROM cve_nvd"
    params = []
    if severity:
        sql += " WHERE severity = ?"
        params.append(severity.upper())
    sql += " ORDER BY published DESC, score DESC LIMIT ?"
    params.append(limit)
    return query(sql, params)


@app.get("/api/cirt")
def cirt(limit: int = Query(50, ge=1, le=200)):
    return query("""SELECT url, kind, title, published FROM cirt
                    ORDER BY published DESC LIMIT ?""", (limit,))
def to_dt(text):
    """It creates a UTC datetime from any format—RSS, ISO, or simply a date."""
    if not text:
        return None
    try:
        d = parsedate_to_datetime(text)
    except Exception:
        try:
            d = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except Exception:
            return None
    if d.tzinfo:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return d


@app.get("/api/feed")
def feed(limit: int = Query(25, ge=1, le=100)):
    items = []
    for r in query("""SELECT source, title, link, published, summary FROM news
                      WHERE source != 'Exploit-DB' ORDER BY id DESC LIMIT 300"""):
        res = classify(r["title"], r["summary"] or "")
        if res:
            items.append({"level": res[0], "title": r["title"], "link": r["link"],
                          "source": r["source"], "detail": res[1], "when": r["published"]})
    for r in query("""SELECT cve_id, vendor, product, name, date_added FROM kev
                      ORDER BY date_added DESC LIMIT 10"""):
        items.append({"level": "CRITICAL", "title": f"{r['cve_id']} — {r['vendor']} {r['product']}",
                      "link": f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}",
                      "source": "CISA KEV", "detail": r["name"], "when": r["date_added"]})
    for r in query("""SELECT url, kind, title, published FROM cirt
                      ORDER BY published DESC LIMIT 10"""):
        items.append({"level": "HIGH", "title": r["title"], "link": r["url"],
                      "source": "BGD e-GOV CIRT", "detail": r["kind"], "when": r["published"]})
    for r in query("""SELECT cve_id, published, score, description FROM cve_nvd
                      WHERE severity='CRITICAL' ORDER BY published DESC LIMIT 10"""):
        items.append({"level": "CRITICAL", "title": r["cve_id"],
                      "link": f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}",
                      "source": "NVD", "detail": f"CVSS {r['score']} • {(r['description'] or '')[:140]}",
                      "when": r["published"]})
    for r in query("""SELECT ghsa_id, cve_id, summary, packages, url, published
                      FROM ghsa WHERE severity='CRITICAL'
                      ORDER BY published DESC LIMIT 10"""):
        items.append({"level": "CRITICAL", "title": r["summary"] or r["ghsa_id"],
                      "link": r["url"], "source": "GitHub Advisory",
                      "detail": r["packages"], "when": r["published"]})
    for it in items:
        it["ts"] = to_dt(it.pop("when"))
    items.sort(key=lambda x: x["ts"] or datetime.min, reverse=True)
    for it in items:
        it["ts"] = it["ts"].isoformat() + "Z" if it["ts"] else ""
    return items[:limit]


@app.get("/api/health")
def health():
    def one(sql):
        rows = query(sql)
        return list(rows[0].values())[0] if rows else None
    return {
        "last_check": one("SELECT value FROM digest_state WHERE key='last_check'"),
        "latest_kev": one("SELECT MAX(date_added) FROM kev"),
        "latest_cirt": one("SELECT MAX(published) FROM cirt"),
        "sources": one("SELECT COUNT(DISTINCT source) FROM news"),
    }


@app.get("/api/ghsa")
def ghsa(severity: str = "", limit: int = Query(50, ge=1, le=200)):
    sql = """SELECT ghsa_id, cve_id, severity, summary, packages, url, published
             FROM ghsa"""
    params = []
    if severity:
        sql += " WHERE severity = ?"
        params.append(severity.upper())
    sql += " ORDER BY published DESC LIMIT ?"
    params.append(limit)
    return query(sql, params)


@app.get("/api/projects")
def projects(limit: int = Query(50, ge=1, le=200)):
    return query("""SELECT repo, section, description, stars, url, sent_at
                    FROM gh_projects ORDER BY sent_at DESC, stars DESC LIMIT ?""",
                 (limit,))

@app.get("/api/trends")
def trends(days: int = Query(30, ge=7, le=90)):
    """Daily counts for the dashboard chart (oldest day first)."""
    from datetime import date, timedelta
    labels = [(date.today() - timedelta(days=i)).isoformat()
              for i in range(days - 1, -1, -1)]

    def per_day(sql):
        got = {r["d"]: r["n"] for r in query(sql, (labels[0],))}
        return [got.get(d, 0) for d in labels]

    return {
        "labels": labels,
        "series": {
            "nvd_critical": per_day("""SELECT substr(published,1,10) AS d, COUNT(*) AS n
                FROM cve_nvd WHERE severity='CRITICAL' AND substr(published,1,10) >= ?
                GROUP BY d"""),
            "kev": per_day("""SELECT date_added AS d, COUNT(*) AS n FROM kev
                WHERE date_added >= ? GROUP BY d"""),
            "ghsa_critical": per_day("""SELECT substr(published,1,10) AS d, COUNT(*) AS n
                FROM ghsa WHERE severity='CRITICAL' AND substr(published,1,10) >= ?
                GROUP BY d"""),
        },
    }