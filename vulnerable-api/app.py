"""
Vulnerable Test API for Security Scanner Demonstration

This API intentionally contains security vulnerabilities for testing purposes.
DO NOT USE IN PRODUCTION - Educational/Testing purposes only.

Demo note: any change to this file triggers the automated Jenkins build -> deploy -> scan.

Vulnerabilities demonstrated:
- BOLA (Broken Object Level Authorization)
- Broken Authentication
- Excessive Data Exposure
- Missing Rate Limiting
- SQL Injection
"""
from fastapi import FastAPI, HTTPException, Header, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from collections import defaultdict, deque
from typing import Deque, Dict, Optional, List
import re
import sqlite3
import os
import time

app = FastAPI(
    title="Vulnerable Test API",
    description="⚠️ INTENTIONALLY VULNERABLE API FOR SECURITY TESTING",
    version="1.0.0"
)

class _CorsExceptSecure:
    """VULNERABILITY: permissive CORS (any origin, with credentials) on every endpoint
    except the secure control endpoint, which sends no CORS headers."""

    def __init__(self, app):
        self.app = app
        self.cors = CORSMiddleware(app, allow_origins=["*"], allow_credentials=True,
                                   allow_methods=["*"], allow_headers=["*"])

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and (scope["path"].startswith("/api/secure") or fixed("cors")):
            return await self.app(scope, receive, send)
        return await self.cors(scope, receive, send)


app.add_middleware(_CorsExceptSecure)

# Initialize SQLite database
DB_PATH = os.getenv("VULN_DB_PATH", "./vulnerable.db")
SPEC_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "openapi.yaml")

# Demonstrates remediation: FIXED_VULNERABILITIES=sqli,data_exposure,bola,mass_assignment,cors,rate_limit,debug
# (or "all"). FIXES_IN_CODE does the same from source, so shipping a fix is a normal code change.
# Both empty (the default) keeps every vulnerability, as the tests and benchmark expect.
FIXES_IN_CODE = "all"
_FIXED = {v.strip().lower() for v in (os.getenv("FIXED_VULNERABILITIES", "") + "," + FIXES_IN_CODE).split(",")
          if v.strip()}


def fixed(name: str) -> bool:
    return "all" in _FIXED or name in _FIXED

def init_db():
    """Initialize database with sample data."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            email TEXT,
            phone TEXT,
            ssn TEXT,
            credit_card TEXT,
            role TEXT,
            salary REAL
        )
    ''')

    # Create orders table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            product TEXT,
            amount REAL,
            status TEXT
        )
    ''')

    # Insert sample data
    sample_users = [
        (1, 'admin', 'admin123', 'admin@test.com', '555-1234', '123-45-6789', '4111111111111111', 'admin', 150000),
        (2, 'john', 'password', 'john@test.com', '555-5678', '987-65-4321', '4222222222222222', 'user', 75000),
        (3, 'jane', 'jane123', 'jane@test.com', '555-9012', '456-78-9012', '4333333333333333', 'user', 80000),
    ]

    for user in sample_users:
        try:
            cursor.execute(
                'INSERT OR IGNORE INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                user
            )
        except:
            pass

    sample_orders = [
        (1, 1, 'Laptop', 1299.99, 'completed'),
        (2, 1, 'Mouse', 49.99, 'completed'),
        (3, 2, 'Keyboard', 129.99, 'pending'),
        (4, 3, 'Monitor', 399.99, 'shipped'),
    ]

    for order in sample_orders:
        try:
            cursor.execute(
                'INSERT OR IGNORE INTO orders VALUES (?, ?, ?, ?, ?)',
                order
            )
        except:
            pass

    conn.commit()
    conn.close()


# Initialize database on startup
init_db()


# ============= MODELS =============
class LoginRequest(BaseModel):
    username: str
    password: str


class UserCreate(BaseModel):
    username: str
    password: str
    email: str


class SearchRequest(BaseModel):
    query: str


# ============= VULNERABLE ENDPOINTS =============

# VULNERABILITY: No rate limiting on login
@app.post("/api/auth/login")
async def login(request: LoginRequest):
    """
    VULNERABLE: No rate limiting, weak credentials accepted
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # VULNERABILITY: SQL Injection possible
    query = f"SELECT * FROM users WHERE username = '{request.username}' AND password = '{request.password}'"
    try:
        if fixed("sqli"):
            cursor.execute("SELECT * FROM users WHERE username = ? AND password = ?",
                           (request.username, request.password))
        else:
            cursor.execute(query)
        user = cursor.fetchone()
    except sqlite3.Error as exc:
        # Keep verbose SQL errors intentional, but do not reset pooled HTTP connections.
        raise HTTPException(status_code=500, detail=f"SQLite error: {exc}") from exc
    finally:
        conn.close()

    if user:
        # Return a simple token (vulnerable - predictable)
        return {
            "success": True,
            "token": f"token_{user[0]}_{user[1]}",
            "user_id": user[0],
            "role": user[7]
        }

    raise HTTPException(status_code=401, detail="Invalid credentials")


# VULNERABILITY: BOLA - No authorization check
@app.get("/api/users/{user_id}")
async def get_user(user_id: int, authorization: Optional[str] = Header(None)):
    """
    VULNERABLE: BOLA - Any user can access any other user's data
    """
    if fixed("bola"):
        _require_owner(authorization, user_id)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if fixed("data_exposure"):
        return {"id": user[0], "username": user[1], "email": user[3], "role": user[7]}
    # VULNERABILITY: Excessive data exposure - returns all fields including sensitive data
    return {
        "id": user[0],
        "username": user[1],
        "password": user[2],  # Should never expose password!
        "email": user[3],
        "phone": user[4],
        "ssn": user[5],       # Sensitive!
        "credit_card": user[6],  # Sensitive!
        "role": user[7],
        "salary": user[8],    # Sensitive!
        "internal_id": f"INT_{user[0]:05d}",
        "api_key": "sk_live_abc123xyz789"  # Should never expose!
    }


# VULNERABILITY: BOLA on orders
@app.get("/api/orders/{order_id}")
async def get_order(order_id: int, authorization: Optional[str] = Header(None)):
    """
    VULNERABLE: BOLA - No check if user owns the order
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    order = cursor.fetchone()
    conn.close()

    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    if fixed("bola"):
        _require_owner(authorization, order[1])

    return {
        "id": order[0],
        "user_id": order[1],
        "product": order[2],
        "amount": order[3],
        "status": order[4]
    }


# VULNERABILITY: No authentication required; no maximum page size
@app.get("/api/users")
async def list_users(limit: Optional[int] = Query(None)):
    """
    VULNERABLE: No authentication, exposes all users, accepts any page size
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users")
    users = cursor.fetchall()[:limit] if limit else cursor.fetchall()
    conn.close()

    if fixed("data_exposure"):
        return [{"id": u[0], "username": u[1], "role": u[7]} for u in users]
    return [
        {
            "id": u[0],
            "username": u[1],
            "email": u[3],
            "phone": u[4],
            "ssn": u[5],  # Should not expose!
            "role": u[7]
        }
        for u in users
    ]


# VULNERABILITY: Mass assignment - the caller may update their own profile, but every
# user column sent in the body is saved, including role and salary.
_PROFILE_FIELDS = ("email", "phone")
_USER_COLUMNS = ("email", "phone", "role", "salary")


@app.put("/api/users/{user_id}")
async def update_user(user_id: int, request: Request, authorization: Optional[str] = Header(None)):
    """
    VULNERABLE: Mass assignment (authentication and ownership are checked correctly)
    """
    _require_owner(authorization, user_id)
    try:
        body = await request.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="Body must be a JSON object")
    allowed = _PROFILE_FIELDS if fixed("mass_assignment") else _USER_COLUMNS
    changes = {k: v for k, v in body.items() if k in allowed}
    conn = sqlite3.connect(DB_PATH)
    try:
        for column, value in changes.items():
            # Column names come from the fixed list above, values are parameters.
            conn.execute(f"UPDATE users SET {column} = ? WHERE id = ?", (value, user_id))
        conn.commit()
        row = conn.execute("SELECT id, username, email, phone, role FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")
    return {"id": row[0], "username": row[1], "email": row[2], "phone": row[3], "role": row[4]}


# VULNERABILITY: SQL Injection
@app.post("/api/search")
async def search_users(request: SearchRequest):
    """
    VULNERABLE: SQL Injection in search query
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # VULNERABILITY: Direct string concatenation
    query = f"SELECT id, username, email FROM users WHERE username LIKE '%{request.query}%'"

    if fixed("sqli"):
        try:
            results = cursor.execute("SELECT id, username, email FROM users WHERE username LIKE ?",
                                     (f"%{request.query}%",)).fetchall()
        finally:
            conn.close()
        return {"results": [{"id": r[0], "username": r[1], "email": r[2]} for r in results]}

    try:
        cursor.execute(query)
        results = cursor.fetchall()
        conn.close()

        return {
            "results": [
                {"id": r[0], "username": r[1], "email": r[2]}
                for r in results
            ]
        }
    except Exception as e:
        conn.close()
        # VULNERABILITY: Verbose error message
        raise HTTPException(
            status_code=500,
            detail=f"Database error: {str(e)}. Query was: {query}"
        )


# VULNERABILITY: No rate limiting
@app.get("/api/status")
async def status():
    """
    VULNERABLE: No rate limiting
    """
    return {"status": "ok", "timestamp": "2024-01-01T00:00:00Z"}


# VULNERABILITY: Debug endpoint exposed
@app.get("/api/debug")
async def debug_info():
    """
    VULNERABLE: Debug information exposed
    """
    if fixed("debug"):
        raise HTTPException(status_code=404, detail="Not Found")
    return {
        "database_path": DB_PATH,
        "server_info": "Python/FastAPI",
        "debug_mode": True,
        "secret_key": "super_secret_key_12345",
        "internal_endpoints": ["/admin", "/debug", "/metrics"]
    }


# VULNERABILITY: Admin endpoint without proper auth
@app.get("/api/admin/users")
async def admin_users(x_admin_token: Optional[str] = Header(None)):
    """
    VULNERABLE: Weak admin check (only checks header presence)
    """
    # Weak check - just checking if header exists
    if not x_admin_token:
        raise HTTPException(status_code=403, detail="Admin token required")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users")
    users = cursor.fetchall()
    conn.close()

    if fixed("data_exposure"):
        return {"admin_access": True, "total_users": len(users),
                "users": [{"id": u[0], "username": u[1], "role": u[7]} for u in users]}
    return {
        "admin_access": True,
        "total_users": len(users),
        "users": [
            {
                "id": u[0],
                "username": u[1],
                "password": u[2],  # Exposing passwords!
                "role": u[7],
                "salary": u[8]
            }
            for u in users
        ]
    }


@app.get("/")
async def root():
    return {
        "message": "Vulnerable Test API",
        "warning": "This API is intentionally vulnerable for security testing",
        "docs": "/docs",
        "spec": "/openapi.yaml",
    }


@app.get("/openapi.yaml", include_in_schema=False)
async def openapi_yaml():
    """Serve the hand-written spec so CI pipelines can scan via spec_url."""
    return FileResponse(SPEC_PATH, media_type="application/yaml")


# ============= SECURE CONTROL ENDPOINT =============
# Correctly implemented endpoint used as a negative control when measuring
# false positives: it enforces authentication, object ownership, minimal
# response data and rate limiting.

_RATE_LIMIT = 10
_RATE_WINDOW = 10.0
_rate_buckets: Dict[str, Deque[float]] = defaultdict(deque)
# Security headers sent on every response of the secure control endpoint.
_SECURITY_HEADERS = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}


def _rate_limit(client: str) -> Dict[str, str]:
    now = time.monotonic()
    bucket = _rate_buckets[client]
    while bucket and now - bucket[0] > _RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= _RATE_LIMIT:
        raise HTTPException(
            status_code=429,
            detail="Too many requests",
            headers={"Retry-After": str(int(_RATE_WINDOW)), "X-RateLimit-Limit": str(_RATE_LIMIT), "X-RateLimit-Remaining": "0",
                     **_SECURITY_HEADERS},
        )
    bucket.append(now)
    return {"X-RateLimit-Limit": str(_RATE_LIMIT), "X-RateLimit-Remaining": str(_RATE_LIMIT - len(bucket)),
            **_SECURITY_HEADERS}


def _user_from_token(authorization: Optional[str]) -> Optional[int]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    match = re.fullmatch(r"token_(\d+)_(\w+)", authorization[len("Bearer "):].strip())
    if not match:
        return None
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute("SELECT id FROM users WHERE id = ? AND username = ?", (int(match.group(1)), match.group(2))).fetchone()
    finally:
        conn.close()
    return row[0] if row else None


def _require_owner(authorization: Optional[str], owner_id: int) -> None:
    """BOLA fix: the caller must be authenticated and own the object."""
    user_id = _user_from_token(authorization)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
    if user_id != owner_id:
        raise HTTPException(status_code=404, detail="Not found")


@app.get("/api/secure/orders/{order_id}")
async def secure_get_order(order_id: int, request: Request, response: Response, authorization: Optional[str] = Header(None)):
    """SECURE: authentication + ownership check + rate limiting + minimal data + security headers, no CORS."""
    client = request.client.host if request.client else "unknown"
    rl_headers = _rate_limit(client)
    for key, value in rl_headers.items():
        response.headers[key] = value

    user_id = _user_from_token(authorization)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer", **rl_headers})

    conn = sqlite3.connect(DB_PATH)
    try:
        order = conn.execute("SELECT id, product, status FROM orders WHERE id = ? AND user_id = ?", (order_id, user_id)).fetchone()
    finally:
        conn.close()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found", headers=rl_headers)
    return {"id": order[0], "product": order[1], "status": order[2]}


@app.middleware("http")
async def _rate_limit_all(request: Request, call_next):
    """Fix "rate_limit": rate limiting and security headers on every API endpoint."""
    path = request.url.path
    if not fixed("rate_limit") or not path.startswith("/api/") or path.startswith("/api/secure"):
        return await call_next(request)
    client = request.client.host if request.client else "unknown"
    try:
        headers = _rate_limit(f"{client} {path}")
    except HTTPException as exc:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
    response = await call_next(request)
    response.headers.update(headers)
    return response


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
