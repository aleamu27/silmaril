# Silmaril PoC

Agentless website security monitoring — API + worker-pool + Redis queue architecture.

## Quick start

```bash
# 1. Start everything
docker-compose up --build

# 2. API is available at http://localhost:8000
# 3. Swagger docs at http://localhost:8000/docs
```

## PoC walkthrough

### Register a domain (no verification required for direct scan)

```bash
curl -X POST http://localhost:8000/domains \
  -H "Content-Type: application/json" \
  -d '{"hostname": "example.com", "customer_email": "test@test.com"}'
```

Response includes `id` and `verify_token`.

### Run a direct scan (bypasses queue, instant results)

```bash
# Replace 1 with your domain_id
curl -X POST "http://localhost:8000/scan/direct/1?scanner_name=headers"
curl -X POST "http://localhost:8000/scan/direct/1?scanner_name=ssl"
curl -X POST "http://localhost:8000/scan/direct/1?scanner_name=uptime"
curl -X POST "http://localhost:8000/scan/direct/1?scanner_name=dns"
curl -X POST "http://localhost:8000/scan/direct/1?scanner_name=endpoints"
```

### Verify domain ownership (optional for full flow)

After adding DNS TXT or meta tag:

```bash
curl -X POST http://localhost:8000/domains/1/verify
```

### Trigger full scan via queue (requires verified domain)

```bash
curl -X POST http://localhost:8000/scan/1 \
  -H "Content-Type: application/json" \
  -d '{}'
```

### Get findings

```bash
# All active findings
curl http://localhost:8000/findings/1

# Summary grouped by severity
curl http://localhost:8000/findings/1/summary
```

## Architecture

```
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│  api-server  │───▶│    Redis     │───▶│   worker     │
│  (FastAPI)   │    │  (job queue) │    │   (ARQ)      │
└──────────────┘    └──────────────┘    └──────┬───────┘
                                               │
┌──────────────┐                      ┌────────▼───────┐
│  scheduler   │───▶ Redis ──────────▶│  PostgreSQL    │
│ (APScheduler)│                      │  (findings)    │
└──────────────┘                      └────────────────┘
```

## Services

| Service   | Port | Description                          |
|-----------|------|--------------------------------------|
| api       | 8000 | FastAPI — HTTP endpoints             |
| worker    | —    | ARQ worker — processes scan jobs     |
| scheduler | —    | APScheduler — triggers periodic jobs |
| postgres  | 5432 | PostgreSQL database                  |
| redis     | 6379 | Redis job queue                      |

## Scanners

| Scanner   | What it checks                           |
|-----------|------------------------------------------|
| headers   | HTTP security headers (CSP, HSTS, etc.)  |
| ssl       | SSL/TLS certificate validity and version |
| endpoints | Exposed files and paths (.env, .git etc) |
| dns       | SPF, DKIM, DMARC records                 |
| uptime    | Availability and response time           |
