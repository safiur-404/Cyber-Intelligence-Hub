import os
import sys
import sqlite3
from fastapi import FastAPI, Query
from fastapi.responses import FileResponse

sys.path.insert(0, os.path.dirname(__file__))
from threat_filter import classify

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DB = os.path.join(ROOT, "hub.db")
INDEX = os.path.join(ROOT, "dashboard", "index.html")

app = FastAPI(title="Cyber Intelligence Hub")


def query(sql, params=()):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    except sqlite3.OperationalError:
        return []  # table এখনো তৈরি হয়নি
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