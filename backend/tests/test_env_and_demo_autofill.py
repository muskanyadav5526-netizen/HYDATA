from __future__ import annotations

from pathlib import Path
import secrets
import pytest
from fastapi.testclient import TestClient

from app.admin_auth import _hash_token, authenticate_admin, bootstrap_env_admin_if_configured
from app.config import (
    get_cors_origins,
    get_session_secret,
    is_demo_autofill_enabled,
    validate_startup_config,
)
from app.database import get_conn
from app.main import app


def test_startup_validation_rejects_missing_or_placeholder_session_secret(
    isolated_db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SESSION_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="SESSION_SECRET_KEY"):
        validate_startup_config()

    monkeypatch.setenv("SESSION_SECRET_KEY", "replace_with_a_64_char_random_hex_secret")
    with pytest.raises(RuntimeError, match="SESSION_SECRET_KEY"):
        validate_startup_config()

    monkeypatch.setenv("SESSION_SECRET_KEY", "short_key")
    with pytest.raises(RuntimeError, match="SESSION_SECRET_KEY"):
        validate_startup_config()


def test_production_rejects_demo_autofill_weak_password_and_wildcard_cors(
    isolated_db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SESSION_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("CORS_ORIGINS", "https://hydata.example.city")

    # 1. Production forbids ENABLE_DEMO_ADMIN_AUTOFILL=true
    monkeypatch.setenv("ENABLE_DEMO_ADMIN_AUTOFILL", "true")
    with pytest.raises(RuntimeError, match="ENABLE_DEMO_ADMIN_AUTOFILL"):
        validate_startup_config()

    # 2. Production forbids weak demo password even if autofill disabled
    monkeypatch.setenv("ENABLE_DEMO_ADMIN_AUTOFILL", "false")
    monkeypatch.setenv("ADMIN_EMAIL", "admin@gmail.com")
    monkeypatch.setenv("ADMIN_INITIAL_PASSWORD", "123456")
    with pytest.raises(RuntimeError, match="too weak"):
        validate_startup_config()

    # 3. Production forbids wildcard CORS
    monkeypatch.setenv("ADMIN_INITIAL_PASSWORD", "Str0ng_Prod_CityGuard!2026")
    monkeypatch.setenv("CORS_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="Wildcard"):
        validate_startup_config()

    # 4. Valid production configuration passes
    monkeypatch.setenv("CORS_ORIGINS", "https://hydata.example.city")
    summary = validate_startup_config()
    assert summary["app_env"] == "production"
    assert summary["demo_autofill_enabled"] is False
    assert is_demo_autofill_enabled() is False
    assert get_cors_origins() == ["https://hydata.example.city"]


def test_env_examples_contain_no_live_secrets_or_demo_password() -> None:
    repo_root = Path(__file__).resolve().parent.parent.parent
    backend_example = (repo_root / "backend" / ".env.example").read_text(encoding="utf-8")
    frontend_example = (repo_root / "frontend" / ".env.example").read_text(encoding="utf-8")

    assert "SESSION_SECRET_KEY=replace_with_" in backend_example
    assert "ADMIN_INITIAL_PASSWORD=replace_with_" in backend_example
    assert "ENABLE_DEMO_ADMIN_AUTOFILL=false" in backend_example
    assert "123456" not in backend_example
    assert "admin@gmail.com" not in backend_example

    assert "SECRET" not in frontend_example
    assert "PASSWORD" not in frontend_example
    assert "123456" not in frontend_example


def test_demo_autofill_endpoint_requires_development_and_explicit_flag(
    isolated_db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    demo_email = "admin@gmail.com"
    demo_pass = "123456"

    with TestClient(app) as client:
        # In test env, endpoint returns 404
        assert client.get("/api/admin/auth/demo-credentials").status_code == 404
        assert client.get("/api/admin/auth/status").json()["demo_autofill_enabled"] is False

        # Even in development with flag=false, returns 404
        monkeypatch.setenv("APP_ENV", "development")
        monkeypatch.setenv("ENABLE_DEMO_ADMIN_AUTOFILL", "false")
        monkeypatch.setenv("ADMIN_EMAIL", demo_email)
        monkeypatch.setenv("ADMIN_INITIAL_PASSWORD", demo_pass)
        assert client.get("/api/admin/auth/demo-credentials").status_code == 404
        assert client.get("/api/admin/auth/status").json()["demo_autofill_enabled"] is False

        # Only when BOTH APP_ENV=development AND ENABLE_DEMO_ADMIN_AUTOFILL=true
        monkeypatch.setenv("ENABLE_DEMO_ADMIN_AUTOFILL", "true")
        status_res = client.get("/api/admin/auth/status")
        assert status_res.status_code == 200
        assert status_res.json()["demo_autofill_enabled"] is True

        demo_res = client.get("/api/admin/auth/demo-credentials")
        assert demo_res.status_code == 200
        assert demo_res.headers.get("cache-control") == "no-store"
        body = demo_res.json()
        assert body["email"] == demo_email
        assert body["password"] == demo_pass
        assert body["demo_only"] is True

        # Autofill endpoint MUST NOT authenticate the caller automatically
        assert client.get("/api/admin/overview").status_code == 401


def test_env_admin_bootstrap_login_and_restart_preservation(
    isolated_db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("SESSION_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("ADMIN_EMAIL", "admin@gmail.com")
    monkeypatch.setenv("ADMIN_INITIAL_PASSWORD", "123456")
    monkeypatch.setenv("ENABLE_DEMO_ADMIN_AUTOFILL", "true")

    with TestClient(app) as client:
        status_json = client.get("/api/admin/auth/status").json()
        assert status_json["admin_configured"] is True
        assert status_json["authenticated"] is False

        # Can authenticate using `email` OR `username` fields cleanly
        login_res = client.post(
            "/api/admin/auth/login",
            json={"email": "admin@gmail.com", "password": "123456"},
        )
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]
        assert login_res.json()["username"] == "admin@gmail.com"
        assert login_res.json()["role"] == "SUPER_ADMIN"

        # Session token stored in DB must use HMAC-SHA256 bound to SESSION_SECRET_KEY
        with get_conn(isolated_db) as conn:
            row = conn.execute("SELECT token_hash FROM admin_sessions").fetchone()
            assert row is not None
            assert row["token_hash"] == _hash_token(token)
            assert row["token_hash"] != token

            # Restarting / calling bootstrap again MUST NOT overwrite existing admin credentials
            monkeypatch.setenv("ADMIN_INITIAL_PASSWORD", "different-password-should-not-apply")
            assert bootstrap_env_admin_if_configured(conn) is False
            assert authenticate_admin(conn, "admin@gmail.com", "123456") is not None
            assert authenticate_admin(conn, "admin@gmail.com", "different-password-should-not-apply") is None

        # Zero secret leaks in authenticated endpoints
        overview_text = client.get(
            "/api/admin/overview",
            headers={"Authorization": f"Bearer {token}"},
        ).text
        assert get_session_secret() not in overview_text
        assert "123456" not in overview_text
