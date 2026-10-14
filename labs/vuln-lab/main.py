"""
vuln-lab: INTENTIONALLY VULNERABLE API. Sirf apne laptop par (127.0.0.1) chalao.
Ye humari practice k liye hai, jisme bugs jaan-boojhkar daale gaye hain.
"""
import traceback

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="vuln-lab", description="Intentionally vulnerable. Localhost only.")

# Database ki jagah ek simple dictionary (sirf seekhne ke liye)
USERS = {
    1: {"id": 1, "username": "alice", "password": "alice123", "email": "alice@test.com",
        "is_admin": False, "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"},
    2: {"id": 2, "username": "bob", "password": "bob123", "email": "bob@test.com",
        "is_admin": False, "password_hash": "e10adc3949ba59abbe56e057f20f883e"},
    3: {"id": 3, "username": "admin", "password": "admin123", "email": "admin@test.com",
        "is_admin": True, "password_hash": "0192023a7bbd73250516f069df18b500"},
}


class LoginBody(BaseModel):
    username: str
    password: str


def current_user(authorization: str | None = Header(default=None)):
    """Header 'Authorization: Bearer tok-<id>' se user pehchanta hai."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    token = authorization.removeprefix("Bearer ")
    for user in USERS.values():
        if token == f"tok-{user['id']}":
            return user
    raise HTTPException(status_code=401, detail="Invalid token")


# BUG B08-style leak: har unhandled error par poora stack trace client ko bhej deta hai
@app.exception_handler(Exception)
async def leak_errors(request, exc):
    trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    return JSONResponse(status_code=500, content={"error": str(exc), "trace": trace})


# ---------- SAFE endpoints (inme koi bug nahi, ye false-positive trap hain) ----------
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/me")
def me(user: dict = Depends(current_user)):
    return {"id": user["id"], "username": user["username"], "email": user["email"]}


# ---------- Login (B05: koi rate limit nahi, jitni baar chaho try karo) ----------
@app.post("/login")
def login(body: LoginBody):
    for user in USERS.values():
        if user["username"] == body.username and user["password"] == body.password:
            return {"token": f"tok-{user['id']}"}
    raise HTTPException(status_code=401, detail="Bad credentials")


# ---------- BUGS ----------
# B01 (BOLA): login hona kaafi hai, ye check hi nahi ki profile tumhari hai ya nahi
@app.get("/users/{user_id}/profile")
def profile(user_id: int, user: dict = Depends(current_user)):
    target = USERS.get(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Not found")
    return {"id": target["id"], "username": target["username"], "email": target["email"]}


# B06 (sensitive data): response me password_hash bhi chala jata hai
@app.get("/users/{user_id}")
def get_user(user_id: int, user: dict = Depends(current_user)):
    target = USERS.get(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Not found")
    return {k: v for k, v in target.items() if k != "password"}


# B02 (no auth): admin stats bina login ke khule hain
@app.get("/admin/stats")
def admin_stats():
    return {"total_users": len(USERS), "admins": 1, "secret_note": "internal only"}


# B04 (crash + trace leak): special characters par unhandled error
@app.get("/search")
def search(q: str = ""):
    if any(ch in q for ch in "'\";%"):
        raise RuntimeError(f"SQL syntax error near '{q}' in: SELECT * FROM items WHERE name LIKE '%{q}%'")
    return {"query": q, "results": ["pen", "book", "bag"]}