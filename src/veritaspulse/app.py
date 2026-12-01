"""FastAPI webhook server and interactive tester UI for VeritasPulse."""

from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.datastructures import UploadFile

from veritaspulse.agent import VerificationResult, VeritasPulseAgent
from veritaspulse.config import Settings, get_settings
from veritaspulse.memory import WindowBufferMemory
from veritaspulse.normalizer import ImageAttachment, normalize_input

TESTER_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>VeritasPulse — Global Fact &amp; Scam Verifier</title>
  <style>
    :root { color-scheme: dark; --bg: #0b1020; --card: #121933; --border: #253059; --text: #e8eefc; --muted: #93a3c8; --accent: #4f8cff; --ok: #22c55e; --warn: #f59e0b; }
    * { box-sizing: border-box; font-family: Inter, system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; display: grid; place-items: center; padding: 24px; }
    .card { width: 100%; max-width: 760px; background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,.4); }
    h1 { margin: 0 0 6px; font-size: 1.5rem; }
    p.sub { margin: 0 0 20px; color: var(--muted); font-size: 0.95rem; }
    label { display: block; font-size: 0.85rem; color: var(--muted); margin: 14px 0 6px; }
    input[type=text], textarea { width: 100%; padding: 11px 13px; border-radius: 10px; border: 1px solid var(--border); background: #0d1328; color: var(--text); font-size: 0.95rem; }
    textarea { min-height: 110px; resize: vertical; }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    button { margin-top: 18px; padding: 12px 18px; border: 0; border-radius: 10px; background: var(--accent); color: white; font-weight: 600; cursor: pointer; font-size: 0.95rem; }
    button:disabled { opacity: 0.6; cursor: wait; }
    pre { margin-top: 20px; background: #090d1c; border: 1px solid var(--border); border-radius: 10px; padding: 14px; white-space: pre-wrap; word-break: break-word; font-size: 0.88rem; line-height: 1.45; }
    .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: rgba(79,140,255,.15); color: #9ec0ff; margin-left: 8px; }
  </style>
</head>
<body>
  <main class="card">
    <h1>VeritasPulse <span class="badge">Global Fact &amp; Scam Verifier</span></h1>
    <p class="sub">Powered by Groq (<code>openai/gpt-oss-120b</code>), URL Inspector, Google Fact Check API, and Tavily/Brave Search.</p>
    <form id="verify-form">
      <div class="row">
        <div>
          <label for="senderId">Sender ID (Window Memory Key, len=4)</label>
          <input id="senderId" name="senderId" type="text" value="web-tester-1" />
        </div>
        <div>
          <label for="attachment">Optional Image Attachment</label>
          <input id="attachment" name="attachment" type="file" accept="image/*" />
        </div>
      </div>
      <label for="message">Message / Claim / Suspicious Link (auto-trimmed at 1,500 chars)</label>
      <textarea id="message" name="message" placeholder="Paste a forwarded claim, phishing SMS, or suspicious URL..."></textarea>
      <button id="submit-btn" type="submit">Verify Now</button>
    </form>
    <pre id="output" hidden></pre>
  </main>
  <script>
    const form = document.getElementById('verify-form');
    const output = document.getElementById('output');
    const btn = document.getElementById('submit-btn');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      btn.disabled = true;
      output.hidden = false;
      output.textContent = 'Analyzing claim and inspecting links...';
      try {
        const fd = new FormData(form);
        const res = await fetch('/verify', { method: 'POST', body: fd });
        const data = await res.json();
        output.textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        output.textContent = 'Request failed: ' + err.message;
      } finally {
        btn.disabled = false;
      }
    });
  </script>
</body>
</html>
"""


def create_app(
    settings: Settings | None = None,
    agent: VeritasPulseAgent | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    resolved_settings = settings or get_settings()
    memory = WindowBufferMemory(window_length=resolved_settings.memory_window_length)
    resolved_agent = agent or VeritasPulseAgent(resolved_settings, memory=memory)

    app = FastAPI(
        title="VeritasPulse - Global Fact & Scam Verifier",
        version="0.1.0",
        description="Standalone AI fact-checking and scam verification webhook service powered by Groq.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.settings = resolved_settings
    app.state.agent = resolved_agent

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return TESTER_HTML

    @app.get("/health")
    async def health() -> dict[str, Any]:
        cfg: Settings = app.state.settings
        return {
            "status": "ok",
            "model": cfg.groq_model,
            "groq_configured": bool(cfg.groq_api_key),
            "search_provider": (
                "tavily"
                if cfg.tavily_api_key
                else ("brave" if cfg.brave_search_api_key else "none")
            ),
            "fact_check_configured": bool(cfg.google_fact_check_api_key),
        }

    @app.post("/verify", response_model=VerificationResult)
    async def verify_webhook(request: Request) -> JSONResponse:
        content_type = (request.headers.get("content-type") or "").lower()
        payload: dict[str, Any] = {}
        attachment: ImageAttachment | None = None

        if "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
            form = await request.form()
            for key, value in form.multi_items():
                if isinstance(value, UploadFile):
                    if value.filename:
                        raw_bytes = await value.read()
                        attachment = ImageAttachment(
                            filename=value.filename,
                            content_type=value.content_type,
                            size_bytes=len(raw_bytes),
                        )
                else:
                    if key == "urls":
                        payload.setdefault("urls", []).append(str(value))
                    else:
                        payload[key] = str(value)
        else:
            raw_body = await request.body()
            if raw_body:
                try:
                    parsed = json.loads(raw_body)
                    if isinstance(parsed, dict):
                        payload = parsed
                except json.JSONDecodeError:
                    payload = {"message": raw_body.decode("utf-8", errors="replace")}

        normalized = normalize_input(
            payload,
            max_chars=app.state.settings.max_input_chars,
            attachment=attachment,
        )
        result = await app.state.agent.verify(normalized)
        status_code = 200
        return JSONResponse(content=result.model_dump(), status_code=status_code)

    return app


app = create_app()
