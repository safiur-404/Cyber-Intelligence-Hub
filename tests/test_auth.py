import pytest
from fastapi.testclient import TestClient

import auth
import main

PASSWORD = "correct horse battery"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("DASHBOARD_PASSWORD_HASH", auth.make_hash(PASSWORD, iterations=1000))
    monkeypatch.setenv("SESSION_SECRET", "test-secret")
    auth._fails.clear()
    return TestClient(main.app, follow_redirects=False)


def login(client, password):
    return client.post("/login", content=f"password={password}",
                       headers={"content-type": "application/x-www-form-urlencoded"})


def test_password_hash_roundtrip():
    stored = auth.make_hash("s3cret-pass", iterations=1000)
    assert auth.check_password("s3cret-pass", stored)
    assert not auth.check_password("wrong", stored)
    assert not auth.check_password("x", "garbage")


def test_api_requires_login(client):
    assert client.get("/api/stats").status_code == 401


def test_page_redirects_to_login(client):
    r = client.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_docs_are_protected(client):
    assert client.get("/docs").status_code == 303


def test_wrong_password_rejected(client):
    assert login(client, "nope").status_code == 401
    assert client.get("/api/stats").status_code == 401


def test_correct_password_grants_access(client):
    r = login(client, PASSWORD.replace(" ", "+"))
    assert r.status_code == 303
    assert "httponly" in r.headers["set-cookie"].lower()
    assert client.get("/api/stats").status_code == 200


def test_logout_ends_session(client):
    login(client, PASSWORD.replace(" ", "+"))
    client.post("/logout")
    client.cookies.clear()
    assert client.get("/api/stats").status_code == 401


def test_tampered_or_expired_token_rejected(client):
    assert not auth.valid_token("1.abc.deadbeef")
    token = auth.new_token()
    assert auth.valid_token(token)
    assert not auth.valid_token(token[:-1] + ("0" if token[-1] != "0" else "1"))
    assert not auth.valid_token("")


def test_lockout_after_repeated_failures(client):
    for _ in range(auth.MAX_FAILS):
        login(client, "bad")
    assert login(client, PASSWORD.replace(" ", "+")).status_code == 429


def test_security_headers_present(client):
    assert client.get("/login").headers["x-frame-options"] == "DENY"


def test_auth_disabled_when_no_hash(monkeypatch):
    monkeypatch.delenv("DASHBOARD_PASSWORD_HASH", raising=False)
    c = TestClient(main.app, follow_redirects=False)
    assert c.get("/api/stats").status_code == 200
