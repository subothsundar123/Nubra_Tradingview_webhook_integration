# Nubra TradingView Webhook Integration

A small FastAPI backend for a TradingView -> Nubra UAT webhook flow.

This version is built for a website-driven Tools experience:
- app signup/login
- broker UAT linking with phone, OTP, and MPIN
- per-user webhook URL generation
- TradingView payload generation
- limit-order-only webhook execution

## Features

- FastAPI backend
- per-user webhook URLs
- per-user passphrase/secret
- SQLite storage for local testing
- RELIANCE-only by default
- limit orders only
- audit logging and recent activity APIs

## Project Structure

```text
tradingview-nubra-webhook/
  app/
    main.py
    symbol_map.py
  logs/
  tests/
  .env.example
  .env.app.example
  .gitignore
  README.md
  requirements.txt
  tools_uat.db   # local only, not for Git
```

## Requirements

- Python 3.11+
- TradingView account with webhook support
- TradingView 2FA enabled
- Nubra UAT credentials
- Public HTTPS URL for the webhook endpoint when testing externally

## Installation

```powershell
cd tradingview-nubra-webhook
pip install -r requirements.txt
```

## Configuration

Create local config files from the examples.

### `.env`
Broker login credentials:

```env
PHONE_NO="0000000000"
MPIN="0000"
```

### `.env.app`
Application/runtime settings:

```env
TOOLS_DB_PATH=tools_uat.db
AUDIT_LOG_FILE=logs/audit.jsonl
PUBLIC_BASE_URL=http://localhost:8000
TOOLS_APP_SECRET=local-tools-secret-change-me
SESSION_TTL_HOURS=168
FRONTEND_ORIGINS=http://localhost:8080,http://127.0.0.1:8080
NUBRA_UAT_BASE_URL=https://uatapi.nubra.io
```

## Symbol Support

Default symbol mapping is in `app/symbol_map.py`.

Current default:

```python
"RELIANCE": 1842210
```

## Run Locally

```powershell
cd tradingview-nubra-webhook
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Health check:

```text
http://localhost:8000/health
```

## Public URL for TradingView

TradingView cannot call `localhost` directly. For testing, expose the backend with Cloudflare Tunnel:

```powershell
cloudflared tunnel --url http://localhost:8000
```

Example public endpoint:

```text
https://your-random-subdomain.trycloudflare.com/webhook/<webhook_key>
```

## Main API Flow

### 1. App auth
- `POST /auth/signup`
- `POST /auth/login`
- `POST /auth/logout`
- `GET /auth/me`

### 2. Broker linking
- `POST /broker/nubra/start-login`
- `POST /broker/nubra/verify-otp`
- `POST /broker/nubra/verify-mpin`
- `GET /broker/nubra/status`
- `POST /broker/nubra/set-active-window`
- `POST /broker/nubra/disconnect`

### 3. Webhook management
- `POST /webhooks/generate`
- `GET /webhooks/current`
- `POST /webhooks/rotate-secret`
- `POST /webhooks/toggle`

### 4. Payload generator
- `POST /payloads/render-template`

### 5. Public TradingView endpoint
- `POST /webhook/{webhook_key}`

## TradingView Payload

This shared version is limit-order-only.

Example payload:

```json
{"passphrase":"change_me","alert_id":"tv_limit_alert","strategy_id":"tv_limit_strategy","symbol":"RELIANCE","side":"BUY","quantity":1,"order_type":"LIMIT","price":1500.0,"exchange":"NSE"}
```

## Safety Notes

- limit orders only
- RELIANCE only by default
- each user gets a different webhook URL and passphrase
- do not commit `.env`, `.env.app`, logs, or local DB files
- this is intended for UAT/testing flow, not production-hardened deployment

## Local Storage

This version stores local test data in SQLite:

- `tools_uat.db`

It also writes audit logs to:

- `logs/audit.jsonl`

## Push to GitHub

Before pushing:
1. keep `.env`, `.env.app`, `logs/`, and local DB files out of Git
2. commit only code, examples, and docs
3. verify `/health`
4. test one limit-order payload end to end

Typical Git flow:

```powershell
git init
git add .gitignore .env.example .env.app.example README.md requirements.txt app tests
git commit -m "Add Nubra TradingView webhook integration"
git branch -M main
git remote add origin <your-github-repo-url>
git push -u origin main
```

## Limitations

- local SQLite only
- not production-hardened
- no PostgreSQL yet
- no queue/retry worker
- limited risk controls
- RELIANCE-only default setup
- limit-order-only execution
