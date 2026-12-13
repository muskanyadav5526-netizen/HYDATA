# HYDATA — Smart City IoT Security Simulation

**Problem Statement 4: Protecting the City's Data**

HYDATA is a software-only smart water tank monitoring and pump control IoT security simulation built for hackathon evaluation. Rather than acting as a static dashboard, it implements a backend-enforced **Security Gateway** that validates **Authentication**, **Encryption / Confidentiality**, **Integrity**, and **Replay Protection** before any reading reaches the **Tank Controller** or live telemetry graph.

## Project Structure

- `backend/` — FastAPI backend, SQLite persistence, modular security protocols, Security Gateway, Water Tank Controller, Virtual Sensor & Attack Simulator, and `pytest` suite.
- `frontend/` — React + Vite + Recharts UI matching the dark cybersecurity Simulation Flow, Configure Simulation, Security Checks Result, Live Dashboard (`Water Level Trend`), and Activity Log layout, plus detailed `Dashboard` and `About` views.
- `docs/SECURITY_DESIGN.md` — Detailed protocol specification, trade-offs, experimental disclaimer, and threat model limitations.

## Quick Start

### 1. Environment Setup (`.env`)
Copy the example environment templates before starting the backend or frontend:
```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env   # optional — uses safe public defaults
```
Generate a cryptographic session signing key (`SESSION_SECRET_KEY`) and place it in `backend/.env`:
```bash
backend/.venv/bin/python -c "import secrets; print(secrets.token_hex(32))"
```
> **Security Rule**: Real `.env` files and `.db` SQLite databases are excluded via `.gitignore` and must never be committed. Only `.env.example` templates are tracked.

### 2. Backend (FastAPI + SQLite)
```bash
cd backend
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --reload --port 8000
```

### 3. Frontend (React + Vite)
```bash
cd frontend
npm run dev
```
Open `http://localhost:5173` in your browser (Vite proxies `/api` requests to `http://127.0.0.1:8000`).

### 4. Run Automated Security Tests
```bash
backend/.venv/bin/pytest -v backend/tests
```

## Environment Configuration & Secrets Architecture (For Evaluation / Judges)

HYDATA separates confidential backend secrets, environment-specific operational settings, ordinary protocol constants, and public frontend configuration:

| Scope | File | Classification | Purpose |
| :--- | :--- | :--- | :--- |
| Backend Secrets & Config | `backend/.env` *(ignored)* | Confidential / Env-Specific | `APP_ENV`, `SESSION_SECRET_KEY`, `DATABASE_URL`, `ADMIN_EMAIL`, `ADMIN_INITIAL_PASSWORD`, `ENABLE_DEMO_ADMIN_AUTOFILL`, `ADMIN_TOKEN_TTL_SECONDS`, `CORS_ORIGINS` |
| Backend Template | `backend/.env.example` *(safe)* | Safe Placeholders | Documents every required & optional backend variable with dummy placeholders |
| Frontend Public Config | `frontend/.env` *(ignored)* | Public Only (`VITE_*`) | `VITE_API_BASE_URL`, `VITE_BACKEND_PROXY_TARGET`, `VITE_MAP_TILE_URL` (zero secrets or admin passwords) |
| Frontend Template | `frontend/.env.example` *(safe)* | Public Defaults | Safe defaults for local Vite dev proxy and map tile URL |

### Key Protections Implemented
- **Fail-Closed Startup Validation**: On launch (`app/config.py`), HYDATA refuses to start if `SESSION_SECRET_KEY` is missing, shorter than 32 characters, or contains an example placeholder.
- **No Insecure Fallbacks**: Session bearer tokens are hashed with HMAC-SHA256 keyed by `SESSION_SECRET_KEY`, and Admin passwords are hashed with PBKDF2-HMAC-SHA256 (`260,000` iterations + per-user random salt) inside SQLite.
- **Controlled Hackathon Demo Autofill**: Clicking the lock icon on `/admin` populates the local demo account **only** when `APP_ENV=development` and `ENABLE_DEMO_ADMIN_AUTOFILL=true`, fetching credentials at runtime from `GET /api/admin/auth/demo-credentials` without embedding passwords in the React bundle and **without** bypassing backend Sign-In verification.
- **Production Hardening via Env**: Switching `APP_ENV=production`, clearing `ENABLE_DEMO_ADMIN_AUTOFILL=false`, replacing `ADMIN_INITIAL_PASSWORD` with a strong password, and restricting `CORS_ORIGINS` enforces production rules automatically—restart `uvicorn` after editing `backend/.env`. If `ENABLE_DEMO_ADMIN_AUTOFILL=true`, wildcard CORS `*`, or weak passwords (`123456`) remain set under `APP_ENV=production`, backend startup fails immediately.

## Demonstrated Scenarios

1. **Valid Reading** — Registered sensor encrypts and signs reading; Authentication, Encryption, Integrity, and Replay checks pass (`ACCEPTED`), controller updates pump state if thresholds (`<= 25%` ON, `>= 80%` OFF) are crossed.
2. **Fake Sensor (Authentication Failure)** — Unregistered `FAKE-SENSOR-99` (or spoofed ID with invalid secret) fails Authentication (`REJECTED`).
3. **Unencrypted Message (Encryption Failure)** — Readable JSON sent on wire (even with `declared_encrypted: true` spoof) fails Encryption (`REJECTED`).
4. **Tampered Data (Integrity Failure)** — Genuine ciphertext bit-flip attack (e.g. `20% -> 90%`) passes Auth & Encryption decryption, then fails Integrity (`REJECTED`).
5. **Additional Extended Scenarios (in Dashboard view & API)** — Replayed old messages, Combined multi-failure attacks, and Connection Interruption & Recovery cycles.

## Security Disclaimer
The default `HYDATA-PROTO/1.0-EXP` protocol is an **experimental educational prototype** designed to demonstrate IoT security verification architecture without external crypto black-boxes. It is **not** production-grade cryptography. An optional `HMAC-SHA256 + CTR` comparison provider is available separately under Settings. See [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md) for full details and hardware limitations.
