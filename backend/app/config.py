from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE_PATH = BASE_DIR / ".env"

# Load local backend/.env before reading environment-backed configuration.
# override=False ensures explicit process/deployment env vars take precedence.
load_dotenv(ENV_FILE_PATH, override=False)

DEFAULT_DB_PATH = str(BASE_DIR / "hydata.db")

DEFAULT_LOW_THRESHOLD = 25.0
DEFAULT_HIGH_THRESHOLD = 76.0
DEFAULT_SECURITY_MODE = "experimental"
DEFAULT_STALE_TIMEOUT_SECONDS = 120.0
DEFAULT_SAFE_MODE_POLICY = "FORCE_OFF"

DEFAULT_ADMIN_TOKEN_TTL_SECONDS = 3600

DEFAULT_RISK_THRESHOLDS = {
    "min_messages_for_scoring": 3,
    "elevated_rejection_rate": 0.25,
    "high_rejection_rate": 0.50,
    "expected_msg_rate_per_hour": 30,
    "attention_score_min": 20,
    "high_risk_score_min": 55,
}

DEFAULT_DEVICES = [
    {
        "device_id": "TANK-SENSOR-01",
        "device_name": "Primary Ultrasonic Tank Sensor",
        "tank_id": "SMART-TANK-A",
        "cred_ref": "CRED-TS01-V1",
    },
    {
        "device_id": "TANK-SENSOR-02",
        "device_name": "Backup Hydrostatic Tank Sensor",
        "tank_id": "SMART-TANK-A",
        "cred_ref": "CRED-TS02-V1",
    },
]

_VALID_APP_ENVS = {"development", "test", "production"}
_PLACEHOLDER_MARKERS = (
    "replace_with",
    "changeme",
    "your_",
    "example_secret",
    "todo",
    "insecure",
    "placeholder",
)
_WEAK_PASSWORDS = {
    "123456",
    "12345678",
    "password",
    "admin",
    "admin123",
    "qwerty",
    "letmein",
}


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    return default


def get_app_env() -> str:
    raw = (os.environ.get("APP_ENV") or "development").strip().lower()
    if raw not in _VALID_APP_ENVS:
        raise RuntimeError(
            f"Invalid APP_ENV={raw!r}. Expected one of: {', '.join(sorted(_VALID_APP_ENVS))}."
        )
    return raw


def get_db_path() -> str:
    override = os.environ.get("HYDATA_DB_PATH") or os.environ.get("CITYGUARD_DB_PATH")
    if override and override.strip():
        return override.strip()

    db_url = (os.environ.get("DATABASE_URL") or "").strip()
    if not db_url:
        return DEFAULT_DB_PATH
    if db_url.startswith("sqlite:////"):
        return "/" + db_url[len("sqlite:////") :]
    if db_url.startswith("sqlite:///"):
        rel_or_abs = db_url[len("sqlite:///") :]
        candidate = Path(rel_or_abs)
        return str(candidate if candidate.is_absolute() else (BASE_DIR / candidate).resolve())
    raise RuntimeError(
        "Unsupported DATABASE_URL scheme. Configure sqlite:///./hydata.db or an absolute sqlite path."
    )


def get_session_secret() -> str:
    secret = (os.environ.get("SESSION_SECRET_KEY") or "").strip()
    lowered = secret.lower()
    if not secret:
        raise RuntimeError(
            "SESSION_SECRET_KEY is missing. Set a cryptographically random >=32-char secret in backend/.env."
        )
    if len(secret) < 32 or any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        raise RuntimeError(
            "SESSION_SECRET_KEY is insecure (<32 chars or placeholder). Replace with a random 64-hex secret."
        )
    return secret


def get_admin_token_ttl_seconds() -> int:
    raw = (
        os.environ.get("ADMIN_TOKEN_TTL_SECONDS")
        or os.environ.get("HYDATA_ADMIN_TOKEN_TTL_SECONDS")
        or str(DEFAULT_ADMIN_TOKEN_TTL_SECONDS)
    ).strip()
    try:
        ttl = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"Invalid ADMIN_TOKEN_TTL_SECONDS value: {raw!r}.") from exc
    if ttl < 60:
        raise RuntimeError("ADMIN_TOKEN_TTL_SECONDS must be at least 60 seconds.")
    return ttl


def get_cors_origins() -> List[str]:
    raw = (os.environ.get("CORS_ORIGINS") or "").strip()
    origins = [item.strip() for item in raw.split(",") if item.strip()]
    if not origins:
        if get_app_env() == "production":
            raise RuntimeError(
                "CORS_ORIGINS must be explicitly configured as comma-separated origins in production."
            )
        return ["http://127.0.0.1:5173", "http://localhost:5173"]
    if get_app_env() == "production" and "*" in origins:
        raise RuntimeError("Wildcard '*' in CORS_ORIGINS is disallowed in production.")
    return origins


def is_demo_autofill_enabled() -> bool:
    """Strictly allow demo autofill ONLY in local development when explicitly opted in."""
    return get_app_env() == "development" and _parse_bool(
        os.environ.get("ENABLE_DEMO_ADMIN_AUTOFILL"),
        default=False,
    )


def get_admin_bootstrap_credentials() -> Tuple[str, str]:
    ident = (
        os.environ.get("ADMIN_EMAIL")
        or os.environ.get("HYDATA_ADMIN_USERNAME")
        or ""
    ).strip()
    password = (
        os.environ.get("ADMIN_INITIAL_PASSWORD")
        or os.environ.get("HYDATA_ADMIN_PASSWORD")
        or ""
    )
    return ident, password


def validate_startup_config() -> Dict[str, Any]:
    """Fail closed at startup if critical secrets or environment rules are violated."""
    app_env = get_app_env()
    get_session_secret()
    db_path = get_db_path()
    ttl = get_admin_token_ttl_seconds()
    cors_origins = get_cors_origins()

    demo_flag = _parse_bool(os.environ.get("ENABLE_DEMO_ADMIN_AUTOFILL"), default=False)
    if app_env == "production" and demo_flag:
        raise RuntimeError(
            "ENABLE_DEMO_ADMIN_AUTOFILL=true is forbidden when APP_ENV=production."
        )

    admin_ident, admin_pass = get_admin_bootstrap_credentials()
    if admin_ident or admin_pass:
        if not admin_ident or not admin_pass:
            raise RuntimeError(
                "Both ADMIN_EMAIL and ADMIN_INITIAL_PASSWORD must be provided together when bootstrapping an admin."
            )
        lower_pass = admin_pass.strip().lower()
        if app_env == "production":
            if (
                len(admin_pass) < 10
                or lower_pass in _WEAK_PASSWORDS
                or any(marker in lower_pass for marker in _PLACEHOLDER_MARKERS)
            ):
                raise RuntimeError(
                    "ADMIN_INITIAL_PASSWORD is too weak or uses a demo/placeholder value for APP_ENV=production."
                )
        elif len(admin_pass) < 6:
            raise RuntimeError(
                "ADMIN_INITIAL_PASSWORD must be at least 6 characters in development/test."
            )

    return {
        "app_env": app_env,
        "db_configured": bool(db_path),
        "session_secret_configured": True,
        "admin_token_ttl_seconds": ttl,
        "cors_origin_count": len(cors_origins),
        "demo_autofill_enabled": is_demo_autofill_enabled(),
    }
