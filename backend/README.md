# VaultGuard Backend

Production-hardened FastAPI backend for **VaultGuard**, handling Mode 2 (Live Log Tracking) and cloud investigation history:

- **JWT Authentication** (`/auth/signup`, `/auth/login`) with bcrypt password hashing
- **API Key Management** (`/api-keys`) with SHA-256 hashed storage and one-time raw key reveal
- **Investigations** (`/investigations`) with strict per-user isolation and JSONB storage
- **Live Log Ingest** (`/ingest`) protected by `X-API-Key`, with PII masking, 60s/120s sliding-window brute-force & lateral movement detection, and Threat Heat Score (0–100)
- **Real-time WebSocket** (`/ws/live?token=<jwt>`) with per-user connection isolation
- **Background Breach Email Alerts** via Resend API with per-`(user_id, intruder_ip)` cooldown
- **Security Hardening**: `slowapi` rate limits, 2 MB / 500-event `/ingest` limits, strict CORS, parameterized SQLAlchemy 2.0 queries, and security headers

## Local Setup

1. Navigate to the `backend` directory and create a virtual environment:

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Configure environment variables:

```bash
cp .env.example .env
# Edit .env with your DATABASE_URL, JWT_SECRET, ALLOWED_ORIGINS, and optional RESEND_API_KEY
```

4. Run the development server:

```bash
uvicorn main:app --reload
```

Verify health check at `http://127.0.0.1:8000/health` (`{"status": "ok"}`).

## Deploying to Render + Supabase

1. **Supabase**:
   - Create a Supabase project and copy the PostgreSQL connection string (**Settings -> Database -> Connection string -> URI**).
   - Ensure `?sslmode=require` is included (the backend also enforces `sslmode=require` automatically for PostgreSQL URLs).
   - Tables (`users`, `api_keys`, `investigations`) are created automatically on startup.

2. **Render**:
   - Create a new **Web Service** pointing to your repository with **Root Directory** set to `backend`.
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - Health Check Path: `/health`
   - Set Environment Variables:
     - `DATABASE_URL`: Your Supabase PostgreSQL URI
     - `JWT_SECRET`: Strong random secret (or auto-generated in `render.yaml`)
     - `ALLOWED_ORIGINS`: Comma-separated frontend URLs (e.g. `https://vaultguard.example.com`)
     - `RESEND_API_KEY` & `FROM_EMAIL` (optional, for email alerts)
