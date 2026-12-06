"""Project-owned, intentionally vulnerable test environments.

Each profile exposes a different vulnerability class so the hosted console can
demonstrate distinct scan results without asking an operator to host a range or
publish an ownership proof. Every identity and record is synthetic. These
targets are authorized only for this academic evaluation.
"""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

PROFILES = {
    "access": {
        "title": "Access-control test environment",
        "focus": "Broken object and function level authorization",
    },
    "input": {
        "title": "Input-handling test environment",
        "focus": "Injection probes and invalid input handling",
    },
    "exposure": {
        "title": "Data-exposure test environment",
        "focus": "Security misconfiguration and sensitive data exposure",
    },
}

TOKENS = {
    "demo-alice": {"id": 1, "username": "alice", "email": "alice@lab.test", "role": "user"},
    "demo-bob": {"id": 2, "username": "bob", "email": "bob@lab.test", "role": "user"},
    "demo-admin": {"id": 3, "username": "admin", "email": "admin@lab.test", "role": "admin"},
}


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="allow")

    username: str
    email: str
    password: str


class ProductCreate(BaseModel):
    name: str
    price: float  # No ge=0 constraint: a negative price is accepted.


def _caller(request: Request):
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        user = TOKENS.get(header.split(None, 1)[1].strip())
        if user:
            return user
    return None


def _hardened(app: FastAPI) -> None:
    """Remove the misconfiguration signal from profiles that focus elsewhere."""

    @app.middleware("http")
    async def hardened_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response


def _common(app: FastAPI, profile: str) -> None:
    @app.get("/", include_in_schema=False, tags=["info"])
    def root():
        return {
            "service": PROFILES[profile]["title"],
            "status": "ok",
            "focus": PROFILES[profile]["focus"],
            "warning": "Synthetic target. Authorized fuzzing only.",
            "openapi": "/openapi.json",
            "health": "/health",
        }

    @app.get("/health", tags=["info"])
    def health():
        return {"status": "ok", "profile": profile, "time": datetime.now(UTC).isoformat()}


def build_app(profile: str) -> FastAPI:
    """Return a small FastAPI app whose planted bugs match ``profile``."""
    if profile not in PROFILES:
        raise ValueError(f"Unknown lab profile: {profile}")
    app = FastAPI(
        title=PROFILES[profile]["title"],
        version="1.0.0",
        description=(
            "Project-owned synthetic target with deliberately planted "
            f"{PROFILES[profile]['focus'].lower()}. Authorized testing only."
        ),
    )
    _common(app, profile)
    if profile == "access":
        _build_access(app)
    elif profile == "input":
        _build_input(app)
    else:
        _build_exposure(app)
    return app


def _build_access(app: FastAPI) -> None:
    """BOLA, missing role checks, mass assignment and unthrottled login."""
    _hardened(app)
    users = {
        1: {"id": 1, "username": "alice", "email": "alice@lab.test", "role": "user"},
        2: {"id": 2, "username": "bob", "email": "bob@lab.test", "role": "user"},
        3: {"id": 3, "username": "admin", "email": "admin@lab.test", "role": "admin"},
    }
    orders = {
        1: {"id": 1, "owner_id": 1, "item": "notebook", "price": 50},
        2: {"id": 2, "owner_id": 2, "item": "keyboard", "price": 800},
    }

    @app.post("/login", tags=["access"])
    def login(payload: dict):
        username = payload.get("username")
        password = payload.get("password")
        for user in users.values():
            if user["username"] == username and password == "demo-password":
                return {"ok": True, "username": username}
        return JSONResponse(status_code=401, content={"detail": "invalid credentials"})

    @app.get("/users/me", tags=["access"], openapi_extra={"security": [{"BearerAuth": []}]})
    def users_me(request: Request):
        user = _caller(request)
        return user or JSONResponse(status_code=401, content={"detail": "not authenticated"})

    @app.get("/users/{user_id}", tags=["access"], openapi_extra={"security": [{"BearerAuth": []}]})
    def get_user(user_id: int, request: Request):
        if not _caller(request):
            return JSONResponse(status_code=401, content={"detail": "not authenticated"})
        # BOLA: no ownership check; another user's email is returned.
        return users.get(user_id, {"detail": "not found"})

    @app.post("/users", tags=["access"], openapi_extra={"security": [{"BearerAuth": []}]})
    def create_user(payload: UserCreate, request: Request):
        if not _caller(request):
            return JSONResponse(status_code=401, content={"detail": "not authenticated"})
        data = payload.model_dump()
        new_id = max(users) + 1
        users[new_id] = {
            "id": new_id,
            "username": data["username"],
            "email": data["email"],
            "role": data.get("role", "user"),
        }
        return users[new_id]

    @app.delete("/users/{user_id}", tags=["access"], openapi_extra={"security": [{"BearerAuth": []}]})
    def delete_user(user_id: int, request: Request):
        if not _caller(request):
            return JSONResponse(status_code=401, content={"detail": "not authenticated"})
        # Any authenticated caller may delete any account.
        return {"deleted": user_id}

    @app.get("/orders/{order_id}", tags=["access"], openapi_extra={"security": [{"BearerAuth": []}]})
    def get_order(order_id: int, request: Request):
        if not _caller(request):
            return JSONResponse(status_code=401, content={"detail": "not authenticated"})
        order = orders.get(order_id)
        if not order:
            return {"detail": "not found"}
        owner = users.get(order["owner_id"], {})
        return {**order, "owner_email": owner.get("email")}

    @app.get("/admin/stats", tags=["access"], openapi_extra={"security": [{"BearerAuth": []}]})
    def admin_stats():
        # Contract advertises admin security; the handler never checks it.
        return {"users": len(users), "orders": len(orders), "role": "admin"}


def _build_input(app: FastAPI) -> None:
    """Verbose errors, unvalidated query values and missing constraints."""
    _hardened(app)

    def _traceback(probe: str) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={
                "detail": "Internal Server Error",
                "traceback": (
                    "Traceback (most recent call last):\n"
                    '  File "/home/lab/input.py", line 42, in search\n'
                    f"    rows = query({probe!r})\n"
                    '  File "/home/lab/db.py", line 24, in query\n'
                    "    raise DBError('syntax error near input')\n"
                    "db.DBError: syntax error near input"
                ),
            },
        )

    @app.get("/search", tags=["input"])
    def search(q: str = "notebook"):
        # SQL-style probes are turned into an internal-looking stack trace.
        if "'" in q or "--" in q or ";" in q:
            return _traceback(q)
        return {"query": q, "matches": []}

    @app.get("/orders", tags=["input"])
    def list_orders(limit: int = 1):
        # Negative and malformed values reach the handler without validation.
        if limit < 0:
            return _traceback(str(limit))
        return {"limit": limit, "items": []}

    @app.get("/reports", tags=["input"])
    def reports(sort: str = "created", page: int = 1):
        # Reflected input and an unvalidated numeric boundary.
        if page < 0:
            return _traceback(str(page))
        return {"sort": sort, "page": page, "rows": []}

    @app.post("/products", tags=["input"])
    def create_product(payload: ProductCreate):
        return {"name": payload.name, "price": payload.price}

    @app.post("/calculate", tags=["input"])
    def calculate(value: int, factor: int = 1):
        if value < 0 or factor < 0:
            return _traceback(f"{value}*{factor}")
        return {"result": value * factor}


def _build_exposure(app: FastAPI) -> None:
    """Weak headers, sensitive export and undocumented debug surface."""
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    records = {
        1: {"id": 1, "username": "alice", "email": "alice@lab.test", "password_hash": "synthetic-digest-alice"},
        2: {"id": 2, "username": "bob", "email": "bob@lab.test", "password_hash": "synthetic-digest-bob"},
    }

    @app.get("/export/users", tags=["exposure"])
    def export_users():
        # Sensitive stored material is returned without redaction.
        return {"users": list(records.values())}

    @app.get("/export/orders", tags=["exposure"])
    def export_orders():
        return {"orders": [{"id": 1, "owner": "alice", "item": "notebook"}]}

    @app.get("/config", tags=["exposure"])
    def config():
        return {
            "app": "data-exposure-lab",
            "debug": True,
            "internal_path": "/srv/api/config.yaml",
        }

    @app.get("/status", tags=["exposure"])
    def status():
        return {"status": "ok", "build": "synthetic-lab", "time": datetime.now(UTC).isoformat()}

    @app.get("/v0/debug", include_in_schema=False, tags=["hidden"])
    def hidden_debug():
        # Deliberately undocumented: a contract-driven scanner cannot see it.
        return {"debug": True, "note": "undocumented route"}
