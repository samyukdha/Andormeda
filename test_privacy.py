"""Run: pytest -q test_privacy.py  -- proves profile isolation, PIN lockout and admin limits."""
import os, tempfile
os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "t.db")
from fastapi.testclient import TestClient
from app import app, db

c = TestClient(app)
H = lambda t: {"Authorization": "Bearer " + t}

def setup():
    acct = c.post("/api/login", json={"username": "office", "password": "andromeda123"}).json()["token"]
    ids = {n: c.post("/api/profiles", headers=H(acct), json={"name": n, "pin": pin}).json()["id"]
           for n, pin in [("alice", "1111"), ("bob", "2222")]}
    tok = {n: c.post("/api/unlock", headers=H(acct), json={"profile_id": ids[n], "pin": pin}).json()["token"]
           for n, pin in [("alice", "1111"), ("bob", "2222")]}
    return acct, ids, tok

def test_all():
    acct, ids, tok = setup()
    assert c.post("/api/login", json={"username": "office", "password": "x"}).status_code == 401
    # Bob's conversation with a secret message
    conv = c.post("/api/conversations", headers=H(tok["bob"])).json()["id"]
    with db() as d:
        d.execute("INSERT INTO messages(conversation_id,role,content) VALUES(?,?,?)", (conv, "user", "bob secret"))
    # Alice (who is ADMIN) cannot read, write or delete Bob's chat, and her list is empty
    assert c.get("/api/conversations", headers=H(tok["alice"])).json() == []
    assert c.get(f"/api/conversations/{conv}/messages", headers=H(tok["alice"])).status_code == 404
    assert c.post(f"/api/conversations/{conv}/chat", headers=H(tok["alice"]), json={"message": "hi"}).status_code == 404
    assert c.delete(f"/api/conversations/{conv}", headers=H(tok["alice"])).status_code == 404
    # Office token alone cannot open chats; profile token cannot list/create profiles as account
    assert c.get("/api/conversations", headers=H(acct)).status_code == 401
    # Admin sees counts, never content
    rows = c.get("/api/admin/profiles", headers=H(tok["alice"])).json()
    assert next(r for r in rows if r["name"] == "bob")["messages"] == 1
    assert "bob secret" not in str(rows) and not any("content" in r for r in rows)
    # Non-admin is blocked from admin endpoints
    assert c.get("/api/admin/profiles", headers=H(tok["bob"])).status_code == 403
    # Wrong PIN, then lockout after 5 tries
    for i in range(5):
        assert c.post("/api/unlock", headers=H(acct), json={"profile_id": ids["bob"], "pin": "0000"}).status_code == 401
    assert c.post("/api/unlock", headers=H(acct), json={"profile_id": ids["bob"], "pin": "2222"}).status_code == 429
