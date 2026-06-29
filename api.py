from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import hashlib
import requests
import secrets

# ── Config ────────────────────────────────────────────────────────────────
SUPABASE_URL = "https://wxymvsfwxznrqzmonouk.supabase.co"
SUPABASE_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Ind4eW12c2Z3eHpucnF6bW9ub3VrIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODI2MzA2MDcsImV4cCI6MjA5ODIwNjYwN30.KJAp4oUVyK9Xghobqn0tsiBEj0CfFl1niU9vuMYcMG8"

HEADERS = {
    "apikey": SUPABASE_KEY,
    "Authorization": f"Bearer {SUPABASE_KEY}",
    "Content-Type": "application/json"
}
REST = f"{SUPABASE_URL}/rest/v1"

# In-memory session token store: { token: username }
active_sessions: dict[str, str] = {}

# ── App ───────────────────────────────────────────────────────────────────
app = FastAPI(title="REC-UNI API")

# ── Helpers ───────────────────────────────────────────────────────────────
def hash_pw(password: str) -> str:
    return hashlib.sha256(f"recuni::{password}".encode()).hexdigest()

def db_get_user(username: str):
    r = requests.get(
        f"{REST}/profiles",
        headers=HEADERS,
        params={"username": f"eq.{username}", "select": "username,password_hash"}
    )
    data = r.json()
    return data[0] if data else None

# ── Request body ──────────────────────────────────────────────────────────
class LoginRequest(BaseModel):
    username: str
    password: str

# ── POST /login ───────────────────────────────────────────────────────────
@app.post("/login")
async def login(body: LoginRequest):
    user = db_get_user(body.username.strip())

    # User not found
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    # Wrong password
    if user["password_hash"] != hash_pw(body.password):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    # Generate session token
    token = secrets.token_hex(32)
    active_sessions[token] = user["username"]

    return {
        "success": True,
        "username": user["username"],
        "token": token
    }

# ── GET /validate ─────────────────────────────────────────────────────────
@app.get("/validate")
async def validate(token: str):
    username = active_sessions.get(token)
    if not username:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return {
        "success": True,
        "username": username
    }
