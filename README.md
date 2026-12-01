---
title: VeritasPulse - Global Fact & Scam Verifier
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
---

# VeritasPulse — Global Fact & Scam Verifier

Standalone Python AI agent service built with **FastAPI**, the **Groq SDK** (`openai/gpt-oss-120b`), **Window Buffer Memory**, **URL Inspector**, **Tavily / Brave Search**, and **Google Fact Check Tools API**.

## Architecture

- **Webhook & UI (`POST /verify`, `GET /`, `GET /health`)**: Accepts JSON payloads or `multipart/form-data` with text, URLs, and optional image attachments.
- **Input Normalizer (`src/veritaspulse/normalizer.py`)**: Extracts `sender_id`, text, URLs, and image metadata, and caps input text at **1,500 characters** for Groq free-tier TPM safety.
- **Window Buffer Memory (`src/veritaspulse/memory.py`)**: Per-`sender_id` sliding window keeping the last **4** conversation turns.
- **Groq AI Agent (`src/veritaspulse/agent.py`)**:
  - Model: `openai/gpt-oss-120b` (configurable via `GROQ_MODEL`), `temperature=0.1`, `max_tokens=600`
  - **Tools**:
    - `web_search`: Tavily (or Brave Search fallback), capped at top **3** concise results
    - `url_inspector`: Checks suspicious TLDs, URL shorteners, IP hosts, punycode, HTTP redirect chains, live TLS/SSL certificate validity, and RDAP domain age
    - `fact_check`: Google Fact Check Tools API (`claims:search`, top 3 results)
  - **Rate-Limit & Fallback Handling**: Retries HTTP 429 / transient errors (**2 retries**, **3000 ms** wait), and returns a friendly busy-quota fallback message (plus optional webhook alert to `FALLBACK_WEBHOOK_URL`) if quota remains exhausted.

## Setup & Run

```powershell
uv sync --dev
Copy-Item .env.example .env
# Edit .env with your GROQ_API_KEY, TAVILY_API_KEY (or BRAVE_SEARCH_API_KEY), and GOOGLE_FACT_CHECK_API_KEY
uv run python -m veritaspulse
```

Open `http://127.0.0.1:8000` for the web tester or send a webhook request:

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/verify" `
  -ContentType "application/json" `
  -Body '{"senderId":"user-123","message":"Urgent! Claim your reward at https://verify-reward.xyz/claim"}'
```

## Tests

```powershell
uv run pytest
```
