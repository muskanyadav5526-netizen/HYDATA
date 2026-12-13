from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import Depends, Header, HTTPException

from app.config import (
    get_admin_bootstrap_credentials,
    get_admin_token_ttl_seconds,
    get_app_env,
    get_session_secret,
)
from app.database import get_conn, utc_now_iso

PBKDF2_ITERATIONS = 260_000


def _hash_token(raw_token: str) -> str:
    """Bind bearer session tokens to environment-configured SESSION_SECRET_KEY via HMAC-SHA256."""
    signing_key = get_session_secret().encode("utf-8")
    return hmac.new(signing_key, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 and random cryptographic salt."""
    salt_bytes = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_bytes.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify password against stored PBKDF2-HMAC-SHA256 hash using constant-time comparison."""
    try:
        algo, iter_str, salt_hex, digest_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt_bytes = bytes.fromhex(salt_hex)
        expected_bytes = bytes.fromhex(digest_hex)
    except (ValueError, TypeError):
        return False

    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, iterations)
    return hmac.compare_digest(candidate, expected_bytes)


def admin_account_count(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT COUNT(*) FROM admin_users").fetchone()
    return int(row[0]) if row else 0


def bootstrap_env_admin_if_configured(conn: sqlite3.Connection) -> bool:
    """Optionally provision initial Super Admin ONLY from explicit environment variables."""
    if admin_account_count(conn) > 0:
        return False
    env_user, env_pass = get_admin_bootstrap_credentials()
    min_len = 6 if get_app_env() == "development" else 8
    if not env_user or len(env_pass) < min_len:
        return False

    conn.execute(
        """
        INSERT INTO admin_users (username, role, password_hash, created_at)
        VALUES (?, 'SUPER_ADMIN', ?, ?)
        """,
        (env_user, hash_password(env_pass), utc_now_iso()),
    )
    return True


def create_initial_admin(conn: sqlite3.Connection, username: str, password: str) -> Dict[str, Any]:
    """Create the single MVP Super Admin account during first-time setup only."""
    if admin_account_count(conn) > 0:
        raise PermissionError("Super Admin account already exists; initial setup is locked.")

    clean_user = username.strip()
    if len(clean_user) < 3:
        raise ValueError("Admin username must be at least 3 characters.")
    if len(password) < 8:
        raise ValueError("Admin password must be at least 8 characters.")

    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO admin_users (username, role, password_hash, created_at)
        VALUES (?, 'SUPER_ADMIN', ?, ?)
        """,
        (clean_user, hash_password(password), now),
    )
    return {"username": clean_user, "role": "SUPER_ADMIN", "created_at": now}


def issue_admin_session(
    conn: sqlite3.Connection,
    *,
    username: str,
    role: str,
    ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    effective_ttl = ttl_seconds if ttl_seconds is not None else get_admin_token_ttl_seconds()
    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_token(raw_token)
    now_dt = datetime.now(timezone.utc)
    expires_dt = now_dt + timedelta(seconds=max(60, effective_ttl))

    conn.execute(
        """
        INSERT INTO admin_sessions (token_hash, username, role, created_at, expires_at, revoked)
        VALUES (?, ?, ?, ?, ?, 0)
        """,
        (token_hash, username, role, now_dt.isoformat(), expires_dt.isoformat()),
    )
    conn.execute(
        "UPDATE admin_users SET last_login_at = ? WHERE username = ?",
        (now_dt.isoformat(), username),
    )
    return {
        "access_token": raw_token,
        "token_type": "Bearer",
        "username": username,
        "role": role,
        "expires_at": expires_dt.isoformat(),
    }


def authenticate_admin(conn: sqlite3.Connection, identifier: str, password: str) -> Optional[Dict[str, Any]]:
    clean = identifier.strip()
    if not clean:
        return None
    row = conn.execute(
        "SELECT username, role, password_hash FROM admin_users WHERE username = ?",
        (clean,),
    ).fetchone()
    if row is None and "@" in clean:
        row = conn.execute(
            "SELECT username, role, password_hash FROM admin_users WHERE LOWER(username) = LOWER(?)",
            (clean,),
        ).fetchone()
    if row is None:
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return issue_admin_session(conn, username=row["username"], role=row["role"])


def validate_admin_token(conn: sqlite3.Connection, raw_token: str) -> Optional[Dict[str, Any]]:
    if not raw_token:
        return None
    token_hash = _hash_token(raw_token)
    row = conn.execute(
        "SELECT token_hash, username, role, expires_at, revoked FROM admin_sessions WHERE token_hash = ?",
        (token_hash,),
    ).fetchone()
    if row is None or int(row["revoked"]) != 0:
        return None

    try:
        exp_dt = datetime.fromisoformat(row["expires_at"])
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None

    if exp_dt <= datetime.now(timezone.utc):
        conn.execute("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))
        return None

    return {
        "username": row["username"],
        "role": row["role"],
        "expires_at": row["expires_at"],
    }


def revoke_admin_token(conn: sqlite3.Connection, raw_token: str) -> bool:
    if not raw_token:
        return False
    token_hash = _hash_token(raw_token)
    cur = conn.execute("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))
    return cur.rowcount > 0


def extract_bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def require_admin_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    """FastAPI dependency enforcing valid authenticated SUPER_ADMIN session."""
    raw_token = extract_bearer_token(authorization)
    if not raw_token:
        raise HTTPException(
            status_code=401,
            detail="Administrator authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    with get_conn() as conn:
        session = validate_admin_token(conn, raw_token)
    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid, expired, or revoked administrator session.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if session.get("role") != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Super Admin privileges required.")
    return session
