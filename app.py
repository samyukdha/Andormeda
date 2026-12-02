"""Andromeda: ONE shared office login, many PRIVATE PIN-protected profiles, one shared LLM key.

Layers:  office login (shared) -> pick profile + PIN -> profile token (30 min)
Privacy: profile_id comes ONLY from the signed profile token; every chat query is filtered by it.
Admin:   manages profiles and sees usage COUNTS only. No endpoint returns anyone's chat content.
"""
import os, sqlite3, time
from collections import defaultdict, deque

import bcrypt, httpx, jwt
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

SECRET = os.getenv("JWT_SECRET", "change-me-in-production")
OFFICE_USER = os.getenv("OFFICE_USER", "office")
OFFICE_PASS = os.getenv("OFFICE_PASS", "andromeda123")
# Any OpenAI-compatible endpoint: Ollama (default), Gemini, OpenAI, Groq...
LLM_URL = os.getenv("LLM_URL", "http://localhost:11434/v1/chat/completions")
LLM_KEY = os.getenv("LLM_KEY", "")
MODEL = os.getenv("MODEL", "llama3.2")
SYSTEM_PROMPT = os.getenv("SYSTEM_PROMPT", "You are Andromeda, a helpful, concise assistant.")
RATE_LIMIT = int(os.getenv("RATE_LIMIT", "10"))  # messages/minute/profile
DB_PATH = os.getenv("DB_PATH", "andromeda.db")

app = FastAPI(title="Andromeda")
bearer = HTTPBearer()


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hp(s: str) -> str:
    return bcrypt.hashpw(s.encode(), bcrypt.gensalt()).decode()


with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS account(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
    CREATE TABLE IF NOT EXISTS profiles(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, pin_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0, disabled INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS conversations(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
        title TEXT NOT NULL DEFAULT 'New chat', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        role TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, action TEXT,
        at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    if not c.execute("SELECT 1 FROM account").fetchone():
        c.execute("INSERT INTO account(username,password_hash) VALUES(?,?)", (OFFICE_USER, hp(OFFICE_PASS)))


# ---------- tokens ----------
def make_token(kind, sub, minutes):
    return jwt.encode({"kind": kind, "sub": str(sub), "exp": int(time.time()) + minutes * 60}, SECRET, "HS256")


def decode(cred: HTTPAuthorizationCredentials, kind: str) -> int:
    try:
        d = jwt.decode(cred.credentials, SECRET, algorithms=["HS256"])
    except Exception:
        raise HTTPException(401, "Invalid or expired token")
    if d.get("kind") != kind:
        raise HTTPException(401, "Wrong token type")
    return int(d["sub"])


def account_ok(cred=Depends(bearer)):
    return decode(cred, "account")


def profile(cred=Depends(bearer)) -> dict:
    pid = decode(cred, "profile")
    with db() as c:
        p = c.execute("SELECT * FROM profiles WHERE id=? AND disabled=0", (pid,)).fetchone()
    if not p:
        raise HTTPException(401, "Profile unavailable")
    return dict(p)


def admin(p=Depends(profile)) -> dict:
    if not p["is_admin"]:  # role read from the DB, never from the client
        raise HTTPException(403, "Admins only")
    return p


def valid_pin(pin: str):
    if not (pin.isdigit() and 4 <= len(pin) <= 6):
        raise HTTPException(400, "PIN must be 4-6 digits")


# ---------- shared office login ----------
class Login(BaseModel):
    username: str
    password: str


@app.post("/api/login")
def login(b: Login):
    with db() as c:
        a = c.execute("SELECT * FROM account").fetchone()
    if b.username != a["username"] or not bcrypt.checkpw(b.password.encode(), a["password_hash"].encode()):
        raise HTTPException(401, "Wrong office username or password")
    return {"token": make_token("account", a["id"], 8 * 60)}


# ---------- profiles ----------
@app.get("/api/profiles")
def list_profiles(_=Depends(account_ok)):
    with db() as c:  # names only, no secrets
        return [dict(r) for r in c.execute("SELECT id,name FROM profiles WHERE disabled=0 ORDER BY id")]


class NewProfile(BaseModel):
    name: str
    pin: str


@app.post("/api/profiles")
def create_profile(b: NewProfile, _=Depends(account_ok)):
    name = b.name.strip()
    if not 1 <= len(name) <= 24:
        raise HTTPException(400, "Name must be 1-24 characters")
    valid_pin(b.pin)
    with db() as c:
        first = c.execute("SELECT COUNT(*) n FROM profiles").fetchone()["n"] == 0  # first profile = admin
        try:
            cur = c.execute("INSERT INTO profiles(name,pin_hash,is_admin) VALUES(?,?,?)", (name, hp(b.pin), int(first)))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Profile name taken")
    return {"id": cur.lastrowid, "is_admin": first}


class Unlock(BaseModel):
    profile_id: int
    pin: str


fails = {}  # profile_id -> (wrong_count, locked_until)


@app.post("/api/unlock")
def unlock(b: Unlock, _=Depends(account_ok)):
    cnt, until = fails.get(b.profile_id, (0, 0))
    if time.time() < until:
        raise HTTPException(429, "Too many wrong PINs. Try again in a minute.")
    with db() as c:
        p = c.execute("SELECT * FROM profiles WHERE id=? AND disabled=0", (b.profile_id,)).fetchone()
    if not p:
        raise HTTPException(404, "Profile not found")
    if not bcrypt.checkpw(b.pin.encode(), p["pin_hash"].encode()):
        cnt += 1
        fails[b.profile_id] = (0, time.time() + 60) if cnt >= 5 else (cnt, 0)
        raise HTTPException(401, "Wrong PIN")
    fails.pop(b.profile_id, None)
    return {"token": make_token("profile", p["id"], 30), "name": p["name"], "is_admin": bool(p["is_admin"])}


# ---------- conversations (ALL filtered by the token's profile id) ----------
def owned(c, conv_id, pid):
    row = c.execute("SELECT * FROM conversations WHERE id=? AND profile_id=?", (conv_id, pid)).fetchone()
    if not row:
        raise HTTPException(404, "Conversation not found")
    return row


@app.get("/api/conversations")
def conversations(p=Depends(profile)):
    with db() as c:
        return [dict(r) for r in c.execute(
            "SELECT id,title,created_at FROM conversations WHERE profile_id=? ORDER BY id DESC", (p["id"],))]


@app.post("/api/conversations")
def new_conversation(p=Depends(profile)):
    with db() as c:
        return {"id": c.execute("INSERT INTO conversations(profile_id) VALUES(?)", (p["id"],)).lastrowid}


@app.delete("/api/conversations/{cid}")
def delete_conversation(cid: int, p=Depends(profile)):
    with db() as c:
        owned(c, cid, p["id"])
        c.execute("DELETE FROM conversations WHERE id=?", (cid,))
    return {"ok": True}


@app.get("/api/conversations/{cid}/messages")
def messages(cid: int, p=Depends(profile)):
    with db() as c:
        owned(c, cid, p["id"])
        return [dict(r) for r in c.execute(
            "SELECT role,content,created_at FROM messages WHERE conversation_id=? ORDER BY id", (cid,))]


recent = defaultdict(deque)


class ChatIn(BaseModel):
    message: str


@app.post("/api/conversations/{cid}/chat")
async def chat(cid: int, b: ChatIn, p=Depends(profile)):
    text = b.message.strip()
    if not text:
        raise HTTPException(400, "Empty message")
    q, now = recent[p["id"]], time.time()
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        raise HTTPException(429, f"Limit is {RATE_LIMIT} messages per minute")
    q.append(now)
    with db() as c:
        conv = owned(c, cid, p["id"])
        c.execute("INSERT INTO messages(conversation_id,role,content) VALUES(?,?,?)", (cid, "user", text))
        if conv["title"] == "New chat":
            c.execute("UPDATE conversations SET title=? WHERE id=?", (text[:40], cid))
        hist = [dict(r) for r in c.execute(
            "SELECT role,content FROM messages WHERE conversation_id=? ORDER BY id", (cid,))]
    try:  # the LLM is stateless: only THIS profile's conversation is sent
        async with httpx.AsyncClient(timeout=180) as cl:
            r = await cl.post(LLM_URL, json={"model": MODEL, "messages": [{"role": "system", "content": SYSTEM_PROMPT}] + hist},
                              headers={"Authorization": f"Bearer {LLM_KEY}"} if LLM_KEY else {})
            r.raise_for_status()
            answer = r.json()["choices"][0]["message"]["content"]
      except httpx.HTTPStatusError as e:
        raise HTTPException(502, f"LLM error {e.response.status_code}: {e.response.text[:300]}")
    except Exception as e:
        raise HTTPException(502, f"LLM unavailable ({type(e).__name__}). Check LLM_URL / LLM_KEY / MODEL.")
    with db() as c:
        c.execute("INSERT INTO messages(conversation_id,role,content) VALUES(?,?,?)", (cid, "assistant", answer))
    return {"role": "assistant", "content": answer}


# ---------- admin: usage counts only, NEVER chat content ----------
def log(actor, action):
    with db() as c:
        c.execute("INSERT INTO audit(actor,action) VALUES(?,?)", (actor, action))


@app.get("/api/admin/profiles")
def admin_profiles(a=Depends(admin)):
    with db() as c:
        return [dict(r) for r in c.execute("""
            SELECT p.id, p.name, p.is_admin, p.disabled,
              (SELECT COUNT(*) FROM messages m JOIN conversations v ON v.id=m.conversation_id
                 WHERE v.profile_id=p.id AND m.role='user') AS messages,
              (SELECT MAX(m.created_at) FROM messages m JOIN conversations v ON v.id=m.conversation_id
                 WHERE v.profile_id=p.id) AS last_active
            FROM profiles p ORDER BY p.id""")]


class PinIn(BaseModel):
    pin: str


@app.post("/api/admin/profiles/{pid}/reset-pin")
def reset_pin(pid: int, b: PinIn, a=Depends(admin)):
    valid_pin(b.pin)
    with db() as c:
        c.execute("UPDATE profiles SET pin_hash=? WHERE id=?", (hp(b.pin), pid))
    fails.pop(pid, None)
    log(a["name"], f"reset PIN of profile {pid}")
    return {"ok": True}


@app.post("/api/admin/profiles/{pid}/toggle")
def toggle(pid: int, a=Depends(admin)):
    if pid == a["id"]:
        raise HTTPException(400, "You cannot disable yourself")
    with db() as c:
        c.execute("UPDATE profiles SET disabled = 1 - disabled WHERE id=?", (pid,))
    log(a["name"], f"toggled profile {pid}")
    return {"ok": True}


@app.delete("/api/admin/profiles/{pid}")
def delete_profile(pid: int, a=Depends(admin)):
    if pid == a["id"]:
        raise HTTPException(400, "You cannot delete yourself")
    with db() as c:
        c.execute("DELETE FROM profiles WHERE id=?", (pid,))  # cascades to chats
    log(a["name"], f"deleted profile {pid}")
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse("static/index.html")
