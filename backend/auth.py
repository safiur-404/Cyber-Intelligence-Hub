"""Single-user password login for the dashboard (standard library only).

Enabled when DASHBOARD_PASSWORD_HASH is set in .env. Create the hash with:
    python backend/auth.py hash
"""
import base64
import getpass
import hashlib
import hmac
import os
import secrets
import sys
import time
from urllib.parse import parse_qs

from dotenv import load_dotenv
from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

load_dotenv()

import logging
from logging.handlers import RotatingFileHandler

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_audit = logging.getLogger("hub.auth")
if not _audit.handlers:
    try:
        os.makedirs(os.path.join(_ROOT, "logs"), exist_ok=True)
        _h = RotatingFileHandler(os.path.join(_ROOT, "logs", "auth.log"),
                                 maxBytes=500_000, backupCount=3, encoding="utf-8")
        _h.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        _audit.addHandler(_h)
    except OSError:
        pass  # If the log file cannot be created, login must still work.
    _audit.setLevel(logging.INFO)
    _audit.propagate = False

COOKIE = "hub_session"
SESSION_SECONDS = 6 * 3600
ITERATIONS = 200_000
MAX_FAILS = 5
LOCK_SECONDS = 300
_fails = {}  # client ip -> (failed attempts, window start)
_fallback_secret = secrets.token_hex(32)  # used if SESSION_SECRET is not set


def make_hash(password, iterations=ITERATIONS):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), iterations)
    return f"pbkdf2:{iterations}:{salt}:{digest.hex()}"


def check_password(password, stored):
    try:
        _, iterations, salt, expected = stored.split(":")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                     bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(digest.hex(), expected)
    except (ValueError, TypeError):
        return False


def enabled():
    return bool(os.getenv("DASHBOARD_PASSWORD_HASH"))


def _secret():
    return (os.getenv("SESSION_SECRET") or _fallback_secret).encode()


def _sign(payload):
    return hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()


def new_token():
    payload = f"{int(time.time()) + SESSION_SECONDS}.{secrets.token_hex(8)}"
    return f"{payload}.{_sign(payload)}"


def valid_token(token):
    if not token:
        return False
    try:
        payload, sig = token.rsplit(".", 1)
        expires = int(payload.split(".")[0])
    except ValueError:
        return False
    return hmac.compare_digest(sig, _sign(payload)) and expires > time.time()


def _locked(ip):
    count, start = _fails.get(ip, (0, 0))
    if count >= MAX_FAILS and time.time() - start < LOCK_SECONDS:
        return True
    if time.time() - start >= LOCK_SECONDS:
        _fails.pop(ip, None)
    return False


def _record_fail(ip):
    if len(_fails) > 5000:  # Drop expired entries so the table cannot grow forever.
        now = time.time()
        for k in [k for k, (_, s) in _fails.items() if now - s >= LOCK_SECONDS]:
            _fails.pop(k, None)
    count, start = _fails.get(ip, (0, time.time()))
    _fails[ip] = (count + 1, start)


LOGIN_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0506;color:#f2e6e7;
font:15px system-ui,"Segoe UI",sans-serif}
form{width:min(340px,90vw);background:#150a0d;border:1px solid #2c1519;border-radius:14px;padding:26px}
h1{margin:0 0 4px;font-size:20px}p{margin:0 0 18px;color:#9b8185;font-size:13px}
input,button{width:100%;box-sizing:border-box;padding:11px 12px;border-radius:8px;font:inherit}
input{background:#0b0506;color:#f2e6e7;border:1px solid #2c1519;margin-bottom:12px}
button{border:0;color:#fff;font-weight:600;cursor:pointer;background:linear-gradient(90deg,#ff4d5a,#c81e2b)}
.err{color:#ff4d5a;font-size:13px;margin-bottom:12px}
</style></head><body><form method="post" action="/login">
<h1>Cyber Intelligence Hub</h1><p>Sign in to continue</p>__ERROR__
<input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required>
<button type="submit">Sign in</button></form></body></html>"""


def _page(error="", status=200):
    html = LOGIN_PAGE.replace("__ERROR__", f'<div class="err">{error}</div>' if error else "")
    return HTMLResponse(html, status_code=status)

async def _read_limited(request, limit=4096):
    """Read the request body, but give up if it is larger than `limit` bytes."""
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)

def install(app):
    if not enabled():
        if os.getenv("REQUIRE_AUTH") == "1":
            raise RuntimeError("REQUIRE_AUTH=1 but DASHBOARD_PASSWORD_HASH is not set")
        print("WARNING: dashboard authentication is DISABLED "
              "(set DASHBOARD_PASSWORD_HASH). Use only on 127.0.0.1.")

    @app.middleware("http")
    async def guard(request, call_next):
        if (not enabled() or request.url.path == "/login"
                or valid_token(request.cookies.get(COOKIE))):
            response = await call_next(request)
        elif request.url.path.startswith("/api/"):
            response = JSONResponse({"detail": "Not authenticated"}, status_code=401)
        else:
            response = RedirectResponse("/login", status_code=303)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/login", include_in_schema=False)
    def login_page():
        return _page() if enabled() else RedirectResponse("/", status_code=303)

    @app.post("/login", include_in_schema=False)
    async def login(request: Request):
        ip = request.client.host if request.client else "unknown"
        if _locked(ip):
            _audit.warning("LOCKED ip=%s", ip)
            return _page("Too many attempts. Try again in a few minutes.", 429)
        raw = await _read_limited(request)
        if raw is None:
            return _page("Request too large.", 413)
        form = parse_qs(raw.decode("utf-8", "ignore"))
        password = form.get("password", [""])[0][:256]
        ok = enabled() and await run_in_threadpool(
            check_password, password, os.getenv("DASHBOARD_PASSWORD_HASH", ""))
        if ok:
            _fails.pop(ip, None)
            _audit.info("LOGIN_OK ip=%s", ip)
            response = RedirectResponse("/", status_code=303)
            secure = (request.url.scheme == "https"
                      or request.headers.get("x-forwarded-proto") == "https")
            response.set_cookie(COOKIE, new_token(),
                                httponly=True, samesite="lax", secure=secure)
            return response
        _record_fail(ip)
        _audit.warning("LOGIN_FAIL ip=%s", ip)
        return _page("Incorrect password.", 401)

    @app.post("/logout", include_in_schema=False)
    def logout():
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(COOKIE)
        return response

    @app.get("/api/auth", include_in_schema=False)
    def auth_status():
        return {"enabled": enabled()}


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "hash":
        pw = getpass.getpass("New dashboard password (min 10 characters): ")
        if len(pw) < 10:
            sys.exit("Too short. Use at least 10 characters.")
        if pw != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match.")
        print("\nAdd these two lines to your .env file:\n")
        print(f"DASHBOARD_PASSWORD_HASH={make_hash(pw)}")
        print(f"SESSION_SECRET={secrets.token_hex(32)}")
    else:
        print("Usage: python backend/auth.py hash")
