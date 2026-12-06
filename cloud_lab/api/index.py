"""Public, intentionally vulnerable demo lab for authorized academic demonstration.

This is the same synthetic target as lab/app.py, adapted for a fixed public URL.
It contains planted bugs only. No real user data or production service is involved.
"""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from mangum import Mangum
from pydantic import BaseModel, ConfigDict

app = FastAPI(
    title="Authorized Vulnerable Demo Lab API",
    version="1.0.0",
    description="Synthetic intentionally vulnerable target for the API security testing project.",
)

# VL-09: permissive CORS. No security hardening headers are added (VL-10).
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

DEMO_PASSWORD = "demo-password"
TOKENS = {
    "demo-alice": {"id": 1, "username": "alice", "email": "alice@lab.test", "role": "user"},
    "demo-bob": {"id": 2, "username": "bob", "email": "bob@lab.test", "role": "user"},
    "demo-admin": {"id": 3, "username": "admin", "email": "admin@lab.test", "role": "admin"},
}
USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@lab.test", "role": "user",
        "password_hash": "$2b$12$alicehash"},
    2: {"id": 2, "username": "bob", "email": "bob@lab.test", "role": "user",
        "password_hash": "$2b$12$bobhash"},
    3: {"id": 3, "username": "admin", "email": "admin@lab.test", "role": "admin",
        "password_hash": "$2b$12$adminhash"},
}
ORDERS = {
    1: {"id": 1, "owner_id": 1, "item": "notebook", "price": 50},
    2: {"id": 2, "owner_id": 2, "item": "keyboard", "price": 800},
}


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="allow")  # VL-04: client may supply undeclared role
    username: str
    email: str
    password: str


class ProductCreate(BaseModel):
    name: str
    price: float  # VL-13: no ge=0 constraint; negative price is accepted


def _user(request: Request, required: bool = True):
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        token = header.split(None, 1)[1].strip()
        if token in TOKENS:
            return TOKENS[token]
    if required:
        return JSONResponse(status_code=401, content={"detail": "not authenticated"})
    return None


def _traceback_probe(value: str):
    """VL-05/VL-06: internal-looking traceback instead of a clean 400."""
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal Server Error",
            "traceback": (
                "Traceback (most recent call last):\n"
                '  File "/home/lab/app.py", line 88, in list_orders\n'
                f"    rows = query_orders({value!r})\n"
                '  File "/home/lab/db.py", line 24, in query_orders\n'
                "    raise DBError('syntax error near input')\n"
                "db.DBError: syntax error near input"
            ),
        },
    )


@app.get("/", include_in_schema=False, tags=["info"])
def root():
    return {
        "service": "Authorized Vulnerable Demo Lab",
        "status": "ok",
        "warning": "Synthetic target. Authorized fuzzing only.",
        "docs": "/docs",
        "openapi": "/openapi.json",
        "health": "/health",
    }


@app.get("/health", tags=["lab"])
def health():
    return {"status": "ok", "time": datetime.now(UTC).isoformat()}


@app.post("/login", tags=["lab"])
def login(payload: dict):
    # VL-02: no throttling, no lockout, always 401 for bad credentials.
    username = payload.get("username")
    password = payload.get("password")
    for user in USERS.values():
        if user["username"] == username and password == DEMO_PASSWORD:
            return {"ok": True, "username": username}
    return JSONResponse(status_code=401, content={"detail": "invalid credentials"})


@app.get("/users/me", tags=["lab"], openapi_extra={"security": [{"BearerAuth": []}]})
def users_me(request: Request):
    user = _user(request)
    if isinstance(user, JSONResponse):
        return user
    return user


@app.get("/users/{user_id}", tags=["lab"], openapi_extra={"security": [{"BearerAuth": []}]})
def get_user(user_id: int, request: Request):
    caller = _user(request)
    if isinstance(caller, JSONResponse):
        return caller
    # VL-01 + VL-07: no ownership check and password hash in response.
    return USERS.get(user_id, {"detail": "not found"})


@app.post("/users", tags=["lab"], openapi_extra={"security": [{"BearerAuth": []}]})
def create_user(payload: UserCreate, request: Request):
    caller = _user(request)
    if isinstance(caller, JSONResponse):
        return caller
    data = payload.model_dump()
    new_id = max(USERS) + 1
    # VL-04: undeclared role is accepted from the request body.
    USERS[new_id] = {
        "id": new_id,
        "username": data["username"],
        "email": data["email"],
        "role": data.get("role", "user"),
        "password_hash": "$2b$12$newhash",
    }
    return USERS[new_id]


@app.delete("/users/{user_id}", tags=["lab"], openapi_extra={"security": [{"BearerAuth": []}]})
def delete_user(user_id: int, request: Request):
    caller = _user(request)
    if isinstance(caller, JSONResponse):
        return caller
    # VL-08: any authenticated caller can delete any user.
    return {"deleted": user_id, "called_by": caller["username"]}


@app.get(
    "/orders",
    tags=["lab"],
    openapi_extra={
        "security": [{"BearerAuth": []}],
        "parameters": [
            {
                "name": "limit", "in": "query", "required": False,
                "schema": {"type": "integer", "default": 1},
                "description": "Maximum number of orders to return.",
            }
        ],
    },
)
def list_orders(request: Request):
    caller = _user(request)
    if isinstance(caller, JSONResponse):
        return caller
    limit = request.query_params.get("limit", "1")
    # VL-05/VL-06: invalid types and SQL-style probes cause a 500 with a traceback.
    if not limit.lstrip("-").isdigit() or "'" in limit or "--" in limit or int(limit) < 0:
        return _traceback_probe(limit)
    return {
        "owner": caller["username"],
        "limit": int(limit),
        "orders": list(ORDERS.values())[: int(limit)],
    }


@app.get("/orders/{order_id}", tags=["lab"], openapi_extra={"security": [{"BearerAuth": []}]})
def get_order(order_id: int, request: Request):
    caller = _user(request)
    if isinstance(caller, JSONResponse):
        return caller
    # VL-01: no owner check on order objects.
    order = ORDERS.get(order_id)
    if not order:
        return {"detail": "not found"}
    owner = USERS.get(order["owner_id"], {})
    return {**order, "owner_email": owner.get("email")}


@app.get("/admin/stats", tags=["lab"], openapi_extra={"security": [{"BearerAuth": []}]})
def admin_stats():
    # VL-03: security is advertised in OpenAPI but the handler never validates it.
    return {"users": len(USERS), "orders": len(ORDERS), "role": "admin"}


@app.post("/products", tags=["lab"], openapi_extra={"security": [{"BearerAuth": []}]})
def create_product(payload: ProductCreate, request: Request):
    caller = _user(request)
    if isinstance(caller, JSONResponse):
        return caller
    # VL-13: price is not constrained; negative values are accepted.
    return {"name": payload.name, "price": payload.price, "created_by": caller["username"]}


@app.get("/config", tags=["lab"])
def config():
    # VL-10: weak headers come from middleware; this endpoint also reveals config.
    return {"app": "vulnerable-lab", "debug": True}


@app.get("/v0/debug", include_in_schema=False, tags=["hidden"])
def hidden_debug():
    # VL-12: undocumented endpoint. A spec-driven scanner cannot know it exists.
    return {"debug": True, "secret": "hidden-debug-only"}


handler = Mangum(app, lifespan="off")
