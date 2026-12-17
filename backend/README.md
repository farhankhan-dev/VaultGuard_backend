# VaultGuard Backend

FastAPI backend for VaultGuard live log tracking and investigation history.

## Local Setup

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --reload
```

Health check: `GET /health` → `{"status": "ok"}`

## Deployment (Render + Supabase)

1. Create a PostgreSQL database on Supabase and copy its connection URI.
2. Deploy `backend/` as a Render Web Service:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/health`
3. Set `DATABASE_URL`, `JWT_SECRET`, `ALLOWED_ORIGINS`, and optional `RESEND_API_KEY` / `FROM_EMAIL` in Render's environment variables.
