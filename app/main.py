import json
import os
import sqlite3
import secrets
import hashlib
import hmac
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, Optional

import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .symbol_map import SYMBOL_TO_REF_ID

ROOT_DIR = Path(__file__).resolve().parents[1]
load_dotenv(ROOT_DIR / ".env")
load_dotenv(ROOT_DIR / ".env.app", override=True)

DB_PATH = Path(os.getenv("TOOLS_DB_PATH", ROOT_DIR / "tools_uat.db"))
AUDIT_LOG_FILE = Path(os.getenv("AUDIT_LOG_FILE", ROOT_DIR / "logs" / "audit.jsonl"))
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/")
APP_SECRET = os.getenv("TOOLS_APP_SECRET", "local-tools-secret-change-me")
SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "168"))
FRONTEND_ORIGINS = [origin.strip() for origin in os.getenv("FRONTEND_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if origin.strip()]
NUBRA_UAT_BASE_URL = os.getenv("NUBRA_UAT_BASE_URL", "https://uatapi.nubra.io").rstrip("/")

app = FastAPI(title="Nubra Tools Backend", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class SignupRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=8)
    full_name: str = Field(..., min_length=2, max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=8)


class StartBrokerLoginRequest(BaseModel):
    phone_no: str = Field(..., min_length=10, max_length=15)


class VerifyOtpRequest(BaseModel):
    phone_no: str = Field(..., min_length=10, max_length=15)
    otp: str = Field(..., min_length=4, max_length=8)


class VerifyMpinRequest(BaseModel):
    mpin: str = Field(..., min_length=4, max_length=8)


class ActiveWindowRequest(BaseModel):
    active_until: datetime


class GenerateWebhookRequest(BaseModel):
    rotate_existing: bool = False


class ToggleWebhookRequest(BaseModel):
    is_active: bool


class RenderPayloadRequest(BaseModel):
    strategy_id: str = Field(default="tv_limit_strategy", min_length=1, max_length=80)
    alert_id: str = Field(default="tv_limit_alert", min_length=1, max_length=80)
    symbol: Literal["RELIANCE"] = "RELIANCE"
    side: Literal["BUY", "SELL"]
    quantity: int = Field(..., gt=0, le=500)
    price: float = Field(..., gt=0)
    exchange: Literal["NSE"] = "NSE"


class IncomingWebhookPayload(BaseModel):
    passphrase: str = Field(..., min_length=1)
    alert_id: str = Field(..., min_length=1)
    strategy_id: str = Field(default="tv_limit_strategy", min_length=1)
    symbol: Literal["RELIANCE", "NSE:RELIANCE"]
    side: Literal["BUY", "SELL"]
    quantity: int = Field(..., gt=0, le=500)
    order_type: Literal["LIMIT"]
    price: float = Field(..., gt=0)
    exchange: Literal["NSE"] = "NSE"


class NubraClientError(Exception):
    pass


@app.exception_handler(NubraClientError)
async def handle_nubra_client_error(request: Request, exc: NubraClientError):
    return JSONResponse(status_code=400, content={'detail': str(exc)})


def utc_now():
    return datetime.now(timezone.utc)


def iso_now():
    return utc_now().isoformat()


def append_audit(event_type: str, payload: dict) -> None:
    AUDIT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG_FILE.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"ts": iso_now(), "event_type": event_type, "payload": payload}, ensure_ascii=True) + "\n")


def hash_secret(value: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()


def create_password_hash(password: str):
    salt = secrets.token_hex(16)
    return salt, hash_secret(password, salt)


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_secret(password, salt), expected_hash)


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def derive_key() -> bytes:
    return hashlib.sha256(APP_SECRET.encode("utf-8")).digest()


def encrypt_text(value: str) -> str:
    raw = value.encode("utf-8")
    key = derive_key()
    encrypted = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(raw))
    return encrypted.hex()


def decrypt_text(value: str) -> str:
    raw = bytes.fromhex(value)
    key = derive_key()
    decrypted = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(raw))
    return decrypted.decode("utf-8")


@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def row_to_dict(row):
    return dict(row) if row else None


def init_db():
    with db() as conn:
        conn.executescript("""
        PRAGMA foreign_keys = ON;
        CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS app_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS broker_connections (id TEXT PRIMARY KEY, user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE, phone_no TEXT, device_id TEXT, encrypted_temp_token TEXT, encrypted_auth_token TEXT, encrypted_session_token TEXT, encrypted_mpin TEXT, status TEXT NOT NULL DEFAULT 'not_connected', active_until TEXT, last_connected_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS webhook_endpoints (id TEXT PRIMARY KEY, user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE, webhook_key TEXT NOT NULL UNIQUE, secret_salt TEXT NOT NULL, secret_hash TEXT NOT NULL, encrypted_secret TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, active_until TEXT, last_used_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS webhook_events (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, webhook_endpoint_id TEXT NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE, status TEXT NOT NULL, remote_ip TEXT, raw_payload TEXT NOT NULL, validation_error TEXT, received_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS order_requests (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, webhook_event_id TEXT REFERENCES webhook_events(id) ON DELETE SET NULL, symbol TEXT NOT NULL, ref_id INTEGER NOT NULL, side TEXT NOT NULL, quantity INTEGER NOT NULL, order_type TEXT NOT NULL, exchange TEXT NOT NULL, limit_price REAL NOT NULL, request_payload TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS order_executions (id TEXT PRIMARY KEY, order_request_id TEXT NOT NULL REFERENCES order_requests(id) ON DELETE CASCADE, broker_order_id TEXT, broker_status TEXT, broker_response TEXT NOT NULL, error_message TEXT, executed_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        """)


def get_user_by_email(email: str):
    with db() as conn:
        return row_to_dict(conn.execute("SELECT * FROM users WHERE email = ?", (email.lower(),)).fetchone())


def create_user(email: str, full_name: str, password: str):
    user_id = secrets.token_hex(16)
    salt, password_hash = create_password_hash(password)
    now = iso_now()
    with db() as conn:
        conn.execute("INSERT INTO users (id, email, full_name, password_salt, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (user_id, email.lower(), full_name, salt, password_hash, now, now))
        return row_to_dict(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())


def create_session(user_id: str):
    token = generate_token()
    token_hash = hash_secret(token, "app-session")
    session_id = secrets.token_hex(16)
    created_at = utc_now()
    expires_at = created_at + timedelta(hours=SESSION_TTL_HOURS)
    with db() as conn:
        conn.execute("INSERT INTO app_sessions (id, user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)", (session_id, user_id, token_hash, created_at.isoformat(), expires_at.isoformat()))
    return token


def get_user_by_session_token(token: str):
    token_hash = hash_secret(token, "app-session")
    with db() as conn:
        row = conn.execute("SELECT u.*, s.id AS session_id, s.expires_at FROM app_sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?", (token_hash, iso_now())).fetchone()
        return row_to_dict(row)


def delete_session(token: str):
    with db() as conn:
        conn.execute("DELETE FROM app_sessions WHERE token_hash = ?", (hash_secret(token, "app-session"),))


def get_broker_connection(user_id: str):
    with db() as conn:
        return row_to_dict(conn.execute("SELECT * FROM broker_connections WHERE user_id = ?", (user_id,)).fetchone())

def get_decrypted_broker_connection(user_id: str):
    connection = get_broker_connection(user_id)
    if not connection:
        return None
    for field in ("encrypted_temp_token", "encrypted_auth_token", "encrypted_session_token", "encrypted_mpin"):
        if connection.get(field):
            connection[field.replace("encrypted_", "")] = decrypt_text(connection[field])
    return connection


def upsert_broker_connection(user_id: str, phone_no=None, device_id=None, temp_token=None, auth_token=None, session_token=None, mpin=None, status=None, active_until=None, last_connected_at=None):
    existing = get_broker_connection(user_id)
    now = iso_now()
    data = {
        "id": existing["id"] if existing else secrets.token_hex(16),
        "user_id": user_id,
        "phone_no": phone_no if phone_no is not None else (existing["phone_no"] if existing else None),
        "device_id": device_id if device_id is not None else (existing["device_id"] if existing else None),
        "encrypted_temp_token": encrypt_text(temp_token) if temp_token else (existing["encrypted_temp_token"] if existing else None),
        "encrypted_auth_token": encrypt_text(auth_token) if auth_token else (existing["encrypted_auth_token"] if existing else None),
        "encrypted_session_token": encrypt_text(session_token) if session_token else (existing["encrypted_session_token"] if existing else None),
        "encrypted_mpin": encrypt_text(mpin) if mpin else (existing["encrypted_mpin"] if existing else None),
        "status": status if status is not None else (existing["status"] if existing else "not_connected"),
        "active_until": active_until if active_until is not None else (existing["active_until"] if existing else None),
        "last_connected_at": last_connected_at if last_connected_at is not None else (existing["last_connected_at"] if existing else None),
        "created_at": existing["created_at"] if existing else now,
        "updated_at": now,
    }
    with db() as conn:
        conn.execute(
            "INSERT INTO broker_connections (id, user_id, phone_no, device_id, encrypted_temp_token, encrypted_auth_token, encrypted_session_token, encrypted_mpin, status, active_until, last_connected_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET phone_no = excluded.phone_no, device_id = excluded.device_id, encrypted_temp_token = excluded.encrypted_temp_token, encrypted_auth_token = excluded.encrypted_auth_token, encrypted_session_token = excluded.encrypted_session_token, encrypted_mpin = excluded.encrypted_mpin, status = excluded.status, active_until = excluded.active_until, last_connected_at = excluded.last_connected_at, updated_at = excluded.updated_at",
            (data["id"], data["user_id"], data["phone_no"], data["device_id"], data["encrypted_temp_token"], data["encrypted_auth_token"], data["encrypted_session_token"], data["encrypted_mpin"], data["status"], data["active_until"], data["last_connected_at"], data["created_at"], data["updated_at"]),
        )
    return get_broker_connection(user_id)


def clear_broker_connection(user_id: str):
    with db() as conn:
        conn.execute("UPDATE broker_connections SET encrypted_temp_token = NULL, encrypted_auth_token = NULL, encrypted_session_token = NULL, encrypted_mpin = NULL, status = 'not_connected', active_until = NULL, last_connected_at = NULL, updated_at = ? WHERE user_id = ?", (iso_now(), user_id))


def set_broker_active_until(user_id: str, active_until: str):
    with db() as conn:
        conn.execute("UPDATE broker_connections SET active_until = ?, updated_at = ? WHERE user_id = ?", (active_until, iso_now(), user_id))
        conn.execute("UPDATE webhook_endpoints SET active_until = ?, updated_at = ? WHERE user_id = ?", (active_until, iso_now(), user_id))


def get_webhook_endpoint(user_id: str):
    with db() as conn:
        data = row_to_dict(conn.execute("SELECT * FROM webhook_endpoints WHERE user_id = ?", (user_id,)).fetchone())
    if data and data.get("encrypted_secret"):
        data["secret"] = decrypt_text(data["encrypted_secret"])
    return data


def get_webhook_endpoint_by_key(webhook_key: str):
    with db() as conn:
        data = row_to_dict(conn.execute("SELECT * FROM webhook_endpoints WHERE webhook_key = ?", (webhook_key,)).fetchone())
    if data and data.get("encrypted_secret"):
        data["secret"] = decrypt_text(data["encrypted_secret"])
    return data


def ensure_webhook_endpoint(user_id: str, rotate_existing: bool = False):
    existing = get_webhook_endpoint(user_id)
    if existing and not rotate_existing:
        return existing
    webhook_key = existing["webhook_key"] if existing and not rotate_existing else generate_token()[:24]
    secret = generate_token()[:24]
    secret_salt = generate_token()
    secret_hash = hash_secret(secret, secret_salt)
    active_until = get_broker_connection(user_id)["active_until"] if get_broker_connection(user_id) else None
    now = iso_now()
    with db() as conn:
        conn.execute(
            "INSERT INTO webhook_endpoints (id, user_id, webhook_key, secret_salt, secret_hash, encrypted_secret, is_active, active_until, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET webhook_key = excluded.webhook_key, secret_salt = excluded.secret_salt, secret_hash = excluded.secret_hash, encrypted_secret = excluded.encrypted_secret, is_active = 1, active_until = excluded.active_until, updated_at = excluded.updated_at",
            (existing["id"] if existing else secrets.token_hex(16), user_id, webhook_key, secret_salt, secret_hash, encrypt_text(secret), 1, active_until, existing["created_at"] if existing else now, now),
        )
    return get_webhook_endpoint(user_id)


def toggle_webhook(user_id: str, is_active: bool):
    with db() as conn:
        conn.execute("UPDATE webhook_endpoints SET is_active = ?, updated_at = ? WHERE user_id = ?", (1 if is_active else 0, iso_now(), user_id))


def touch_webhook_last_used(endpoint_id: str):
    with db() as conn:
        conn.execute("UPDATE webhook_endpoints SET last_used_at = ?, updated_at = ? WHERE id = ?", (iso_now(), iso_now(), endpoint_id))


def create_webhook_event(user_id: str, endpoint_id: str, status_value: str, raw_payload: dict, remote_ip: Optional[str], validation_error: Optional[str] = None):
    event_id = secrets.token_hex(16)
    with db() as conn:
        conn.execute("INSERT INTO webhook_events (id, user_id, webhook_endpoint_id, status, remote_ip, raw_payload, validation_error, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (event_id, user_id, endpoint_id, status_value, remote_ip, json.dumps(raw_payload), validation_error, iso_now()))
    return event_id


def create_order_request(user_id: str, event_id: str, payload: dict, ref_id: int):
    req_id = secrets.token_hex(16)
    now = iso_now()
    with db() as conn:
        conn.execute("INSERT INTO order_requests (id, user_id, webhook_event_id, symbol, ref_id, side, quantity, order_type, exchange, limit_price, request_payload, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (req_id, user_id, event_id, "RELIANCE", ref_id, payload["side"], payload["quantity"], "LIMIT", payload["exchange"], payload["price"], json.dumps(payload), "pending", now, now))
    return req_id


def update_order_request_status(order_request_id: str, status_value: str):
    with db() as conn:
        conn.execute("UPDATE order_requests SET status = ?, updated_at = ? WHERE id = ?", (status_value, iso_now(), order_request_id))


def create_order_execution(order_request_id: str, broker_order_id, broker_status, broker_response: dict, error_message):
    execution_id = secrets.token_hex(16)
    now = iso_now()
    with db() as conn:
        conn.execute("INSERT INTO order_executions (id, order_request_id, broker_order_id, broker_status, broker_response, error_message, executed_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (execution_id, order_request_id, broker_order_id, broker_status, json.dumps(broker_response), error_message, now, now, now))
    return execution_id


def recent_activity(user_id: str, limit: int = 10):
    with db() as conn:
        webhook_rows = conn.execute("SELECT id, status, validation_error, received_at, raw_payload FROM webhook_events WHERE user_id = ? ORDER BY received_at DESC LIMIT ?", (user_id, limit)).fetchall()
        order_rows = conn.execute("SELECT r.id, r.symbol, r.side, r.quantity, r.limit_price, r.status, r.created_at, e.broker_order_id, e.broker_status, e.error_message FROM order_requests r LEFT JOIN order_executions e ON e.order_request_id = r.id WHERE r.user_id = ? ORDER BY r.created_at DESC LIMIT ?", (user_id, limit)).fetchall()
    return {"webhooks": [{**dict(row), "raw_payload": json.loads(row["raw_payload"])} for row in webhook_rows], "orders": [dict(row) for row in order_rows]}


def nubra_request(path: str, *, headers=None, json_body=None):
    response = requests.post(f"{NUBRA_UAT_BASE_URL}{path}", headers=headers, json=json_body, timeout=20)
    try:
        payload = response.json()
    except ValueError as exc:
        raise NubraClientError(f"Invalid Nubra response: {response.text}") from exc
    if not response.ok:
        raise NubraClientError(payload.get("error") or payload.get("message") or response.text)
    return payload


def send_phone_otp(phone_no: str):
    first = nubra_request("/sendphoneotp", headers={"Content-Type": "application/json"}, json_body={"phone": phone_no, "skip_totp": False})
    second = nubra_request("/sendphoneotp", headers={"Content-Type": "application/json", "x-temp-token": first["temp_token"]}, json_body={"phone": phone_no, "skip_totp": True})
    return second["temp_token"]


def verify_phone_otp(phone_no: str, otp: str, temp_token: str, device_id: str):
    payload = nubra_request("/verifyphoneotp", headers={"Content-Type": "application/json", "x-temp-token": temp_token, "x-device-id": device_id}, json_body={"phone": phone_no, "otp": otp})
    return payload["auth_token"]


def verify_mpin(auth_token: str, mpin: str, device_id: str):
    payload = nubra_request("/verifypin", headers={"Content-Type": "application/json", "x-device-id": device_id, "Authorization": f"Bearer {auth_token}"}, json_body={"pin": mpin})
    return payload["session_token"]


def place_limit_order(session_token: str, device_id: str, order_payload: dict):
    return nubra_request("/orders/v2/single", headers={"Content-Type": "application/json", "x-device-id": device_id, "Authorization": f"Bearer {session_token}"}, json_body=order_payload)


def serialize_user(user: dict):
    return {"id": user["id"], "email": user["email"], "full_name": user["full_name"], "is_active": bool(user["is_active"])}


def format_broker_status(connection):
    if not connection:
        return {"status": "not_connected", "phone_no": None, "device_id": None, "active_until": None, "last_connected_at": None}
    return {"status": connection["status"], "phone_no": connection["phone_no"], "device_id": connection["device_id"], "active_until": connection["active_until"], "last_connected_at": connection["last_connected_at"]}


def format_webhook_response(endpoint):
    if not endpoint:
        return None
    return {"webhook_key": endpoint["webhook_key"], "url": f"{PUBLIC_BASE_URL}/webhook/{endpoint['webhook_key']}", "passphrase": endpoint["secret"], "is_active": bool(endpoint["is_active"]), "active_until": endpoint["active_until"], "last_used_at": endpoint["last_used_at"]}


def get_current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    user = get_user_by_session_token(authorization.split(" ", 1)[1].strip())
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")
    return user


def ensure_active_broker(user_id: str):
    connection = get_decrypted_broker_connection(user_id)
    if not connection or connection["status"] != "connected":
        raise HTTPException(status_code=400, detail="Nubra UAT account is not connected")
    if not connection.get("active_until") or datetime.fromisoformat(connection["active_until"]) <= datetime.now(timezone.utc):
        raise HTTPException(status_code=403, detail="Broker connection has expired")
    if not connection.get("session_token"):
        raise HTTPException(status_code=400, detail="Broker session token is unavailable")
    return connection


@app.on_event("startup")
async def startup_event():
    init_db()


@app.get("/health")
async def health():
    return {"status": "ok", "public_base_url": PUBLIC_BASE_URL, "supported_symbols": list(SYMBOL_TO_REF_ID.keys()), "order_support": ["LIMIT"]}


@app.post("/auth/signup")
async def signup(payload: SignupRequest):
    if get_user_by_email(payload.email):
        raise HTTPException(status_code=409, detail="Email already registered")
    user = create_user(payload.email, payload.full_name, payload.password)
    token = create_session(user["id"])
    append_audit("auth_signup", {"user_id": user["id"], "email": user["email"]})
    return {"token": token, "user": serialize_user(user)}


@app.post("/auth/login")
async def login(payload: LoginRequest):
    user = get_user_by_email(payload.email)
    if not user or not verify_password(payload.password, user["password_salt"], user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = create_session(user["id"])
    append_audit("auth_login", {"user_id": user["id"], "email": user["email"]})
    return {"token": token, "user": serialize_user(user)}


@app.post("/auth/logout")
async def logout(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    delete_session(authorization.split(" ", 1)[1].strip())
    return {"status": "logged_out"}


@app.get("/auth/me")
async def auth_me(user: dict = Depends(get_current_user)):
    return {"user": serialize_user(user)}


@app.post("/broker/nubra/start-login")
async def broker_start_login(payload: StartBrokerLoginRequest, user: dict = Depends(get_current_user)):
    temp_token = send_phone_otp(payload.phone_no)
    connection = upsert_broker_connection(user["id"], phone_no=payload.phone_no, device_id=f"tools-{user['id'][:8]}", temp_token=temp_token, status="otp_sent")
    return {"status": "otp_sent", "broker": format_broker_status(connection)}


@app.post("/broker/nubra/verify-otp")
async def broker_verify_otp(payload: VerifyOtpRequest, user: dict = Depends(get_current_user)):
    connection = get_decrypted_broker_connection(user["id"])
    if not connection or not connection.get("temp_token"):
        raise HTTPException(status_code=400, detail="OTP flow has not been started")
    try:
        auth_token = verify_phone_otp(payload.phone_no, payload.otp, connection["temp_token"], connection["device_id"])
    except NubraClientError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    connection = upsert_broker_connection(user["id"], phone_no=payload.phone_no, auth_token=auth_token, status="otp_verified")
    return {"status": "otp_verified", "broker": format_broker_status(connection)}


@app.post("/broker/nubra/verify-mpin")
async def broker_verify_mpin(payload: VerifyMpinRequest, user: dict = Depends(get_current_user)):
    connection = get_decrypted_broker_connection(user["id"])
    if not connection or not connection.get("auth_token"):
        raise HTTPException(status_code=400, detail="OTP must be verified before MPIN")
    try:
        session_token = verify_mpin(connection["auth_token"], payload.mpin, connection["device_id"])
    except NubraClientError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    active_until = (datetime.now(timezone.utc) + timedelta(hours=8)).replace(minute=0, second=0, microsecond=0).isoformat()
    connection = upsert_broker_connection(user["id"], session_token=session_token, mpin=payload.mpin, status="connected", active_until=active_until, last_connected_at=iso_now())
    return {"status": "connected", "broker": format_broker_status(connection)}


@app.get("/broker/nubra/status")
async def broker_status(user: dict = Depends(get_current_user)):
    return {"broker": format_broker_status(get_broker_connection(user["id"]))}


@app.post("/broker/nubra/set-active-window")
async def broker_set_active_window(payload: ActiveWindowRequest, user: dict = Depends(get_current_user)):
    if payload.active_until <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="active_until must be in the future")
    set_broker_active_until(user["id"], payload.active_until.astimezone(timezone.utc).isoformat())
    return {"broker": format_broker_status(get_broker_connection(user["id"]))}


@app.post("/broker/nubra/disconnect")
async def broker_disconnect(user: dict = Depends(get_current_user)):
    clear_broker_connection(user["id"])
    return {"status": "disconnected"}


@app.post("/webhooks/generate")
async def generate_webhook(payload: GenerateWebhookRequest, user: dict = Depends(get_current_user)):
    ensure_active_broker(user["id"])
    return {"webhook": format_webhook_response(ensure_webhook_endpoint(user["id"], rotate_existing=payload.rotate_existing))}


@app.get("/webhooks/current")
async def current_webhook(user: dict = Depends(get_current_user)):
    return {"webhook": format_webhook_response(get_webhook_endpoint(user["id"]))}


@app.post("/webhooks/rotate-secret")
async def rotate_secret(user: dict = Depends(get_current_user)):
    return {"webhook": format_webhook_response(ensure_webhook_endpoint(user["id"], rotate_existing=True))}


@app.post("/webhooks/toggle")
async def webhook_toggle(payload: ToggleWebhookRequest, user: dict = Depends(get_current_user)):
    toggle_webhook(user["id"], payload.is_active)
    return {"webhook": format_webhook_response(get_webhook_endpoint(user["id"]))}


@app.post("/payloads/render-template")
async def render_payload(payload: RenderPayloadRequest, user: dict = Depends(get_current_user)):
    endpoint = get_webhook_endpoint(user["id"])
    if not endpoint:
        raise HTTPException(status_code=400, detail="Generate a webhook before rendering payloads")
    body = {"passphrase": endpoint["secret"], "alert_id": payload.alert_id, "strategy_id": payload.strategy_id, "symbol": payload.symbol, "side": payload.side, "quantity": payload.quantity, "order_type": "LIMIT", "price": payload.price, "exchange": payload.exchange}
    return {"payload": body, "payload_json": json.dumps(body, separators=(",", ":"), ensure_ascii=True)}


@app.get("/activity/recent")
async def activity_recent(user: dict = Depends(get_current_user)):
    return recent_activity(user["id"])


@app.get("/tools/bootstrap")
async def tools_bootstrap(user: dict = Depends(get_current_user)):
    return {"user": serialize_user(user), "broker": format_broker_status(get_broker_connection(user["id"])), "webhook": format_webhook_response(get_webhook_endpoint(user["id"])), "activity": recent_activity(user["id"], limit=6), "public_base_url": PUBLIC_BASE_URL, "supported_symbols": list(SYMBOL_TO_REF_ID.keys())}


@app.post("/webhook/{webhook_key}")
async def handle_tradingview_webhook(webhook_key: str, request: Request, payload: IncomingWebhookPayload):
    endpoint = get_webhook_endpoint_by_key(webhook_key)
    if not endpoint:
        raise HTTPException(status_code=404, detail="Webhook not found")
    if not endpoint["is_active"]:
        raise HTTPException(status_code=403, detail="Webhook is disabled")
    if endpoint.get("active_until") and datetime.fromisoformat(endpoint["active_until"]) <= datetime.now(timezone.utc):
        raise HTTPException(status_code=403, detail="Webhook has expired")
    broker = ensure_active_broker(endpoint["user_id"])
    if hash_secret(payload.passphrase, endpoint["secret_salt"]) != endpoint["secret_hash"]:
        create_webhook_event(endpoint["user_id"], endpoint["id"], "rejected", payload.model_dump(), request.client.host if request.client else None, "Invalid passphrase")
        raise HTTPException(status_code=401, detail="Invalid passphrase")
    ref_id = SYMBOL_TO_REF_ID["RELIANCE"]
    event_id = create_webhook_event(endpoint["user_id"], endpoint["id"], "received", payload.model_dump(), request.client.host if request.client else None)
    order_request_id = create_order_request(endpoint["user_id"], event_id, payload.model_dump(), ref_id)
    order_payload = {"ref_id": ref_id, "order_type": "ORDER_TYPE_REGULAR", "order_qty": payload.quantity, "order_side": "ORDER_SIDE_BUY" if payload.side == "BUY" else "ORDER_SIDE_SELL", "order_delivery_type": "ORDER_DELIVERY_TYPE_CNC", "validity_type": "DAY", "price_type": "LIMIT", "order_price": int(round(payload.price * 100)), "exchange": payload.exchange, "tag": f"tv_{payload.strategy_id}"}
    try:
        broker_response = place_limit_order(broker["session_token"], broker["device_id"], order_payload)
        update_order_request_status(order_request_id, "submitted")
        create_order_execution(order_request_id, broker_response.get("order_id") or broker_response.get("orderId"), broker_response.get("status") or broker_response.get("order_status") or "submitted", broker_response, None)
        touch_webhook_last_used(endpoint["id"])
        return {"status": "accepted", "webhook_key": webhook_key, "order_request_id": order_request_id, "execution": broker_response}
    except NubraClientError as exc:
        update_order_request_status(order_request_id, "failed")
        create_order_execution(order_request_id, None, "failed", {}, str(exc))
        raise HTTPException(status_code=500, detail=f"Order failed: {exc}")



