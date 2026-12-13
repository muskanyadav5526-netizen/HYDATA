from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path
import pytest

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.database import get_conn
from app.simulator import initialize_database_with_seed

_ENV_KEYS_TO_ISOLATE = (
    "HYDATA_DB_PATH",
    "APP_ENV",
    "ADMIN_EMAIL",
    "ADMIN_INITIAL_PASSWORD",
    "HYDATA_ADMIN_USERNAME",
    "HYDATA_ADMIN_PASSWORD",
    "ENABLE_DEMO_ADMIN_AUTOFILL",
    "SESSION_SECRET_KEY",
)


@pytest.fixture()
def isolated_db(tmp_path: Path):
    db_file = str(tmp_path / "test_hydata.db")
    saved = {k: os.environ.get(k) for k in _ENV_KEYS_TO_ISOLATE}

    os.environ["HYDATA_DB_PATH"] = db_file
    os.environ["APP_ENV"] = "test"
    os.environ["SESSION_SECRET_KEY"] = secrets.token_hex(32)
    os.environ["ENABLE_DEMO_ADMIN_AUTOFILL"] = "false"
    for key in (
        "ADMIN_EMAIL",
        "ADMIN_INITIAL_PASSWORD",
        "HYDATA_ADMIN_USERNAME",
        "HYDATA_ADMIN_PASSWORD",
    ):
        os.environ.pop(key, None)

    with get_conn(db_file) as conn:
        initialize_database_with_seed(conn, seed_demo_data=False)
    try:
        yield db_file
    finally:
        for key, prev in saved.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
