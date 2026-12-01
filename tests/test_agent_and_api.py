"""Tests for VeritasPulseAgent tool-calling, 429 retry, fallback alert, and FastAPI endpoints."""

from types import SimpleNamespace
from typing import Any

import groq
import httpx
import pytest
from fastapi.testclient import TestClient

from veritaspulse.agent import FRIENDLY_BUSY_MESSAGE, VeritasPulseAgent
from veritaspulse.app import create_app
from veritaspulse.config import Settings
from veritaspulse.normalizer import normalize_input


def _make_rate_limit_error() -> groq.RateLimitError:
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    resp = httpx.Response(429, request=req, json={"error": {"message": "Rate limit exceeded"}})
    return groq.RateLimitError("429 Too Many Requests", response=resp, body=None)


def _make_chat_response(content: str = "", tool_calls: list[Any] | None = None) -> SimpleNamespace:
    msg = SimpleNamespace(content=content, tool_calls=tool_calls or [])
    return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


class FakeCompletions:
    def __init__(self, script: list[Any]) -> None:
        self._script = list(script)
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        next_item = self._script.pop(0)
        if isinstance(next_item, Exception):
            raise next_item
        return next_item


def _fake_groq(script: list[Any]) -> SimpleNamespace:
    completions = FakeCompletions(script)
    return SimpleNamespace(chat=SimpleNamespace(completions=completions))


@pytest.mark.asyncio
async def test_agent_executes_tool_call_and_saves_memory() -> None:
    tool_call = SimpleNamespace(
        id="tc_1",
        function=SimpleNamespace(
            name="fact_check",
            arguments='{"claim_query": "earth is flat"}',
        ),
    )

    def http_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "claims": [
                    {
                        "text": "Earth is flat",
                        "claimReview": [
                            {
                                "publisher": {"name": "AFP Fact Check"},
                                "textualRating": "False",
                                "url": "https://factcheck.afp.com/example",
                            }
                        ],
                    }
                ]
            },
        )

    settings = Settings(
        groq_api_key="test-key",
        google_fact_check_api_key="gfc-key",
        groq_model="llama-3.3-70b-versatile",
        groq_temperature=0.1,
        groq_max_tokens=600,
    )
    fake_groq = _fake_groq(
        [
            _make_chat_response(tool_calls=[tool_call]),
            _make_chat_response(content="Verdict: False | Risk Level: Low"),
        ]
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(http_handler)) as http_client:
        agent = VeritasPulseAgent(settings, groq_client=fake_groq, http_client=http_client)
        norm = normalize_input({"senderId": "s-42", "message": "Is the earth flat?"})
        result = await agent.verify(norm)

    assert result.status == "ok"
    assert result.fallback is False
    assert "Verdict: False" in result.analysis
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].tool == "fact_check"
    assert fake_groq.chat.completions.calls[0]["model"] == "llama-3.3-70b-versatile"
    assert fake_groq.chat.completions.calls[0]["temperature"] == 0.1
    assert fake_groq.chat.completions.calls[0]["max_tokens"] == 600
    assert len(agent.memory.get_messages("s-42")) == 2


@pytest.mark.asyncio
async def test_agent_retries_twice_with_3000ms_wait_on_429_then_succeeds() -> None:
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    settings = Settings(groq_api_key="test-key", retry_max_attempts=3, retry_wait_ms=3000)
    fake_groq = _fake_groq(
        [
            _make_rate_limit_error(),
            _make_rate_limit_error(),
            _make_chat_response(content="Verdict: Verified"),
        ]
    )
    agent = VeritasPulseAgent(settings, groq_client=fake_groq, sleep_fn=fake_sleep)
    norm = normalize_input({"senderId": "u1", "message": "Hello"})
    result = await agent.verify(norm)

    assert result.status == "ok"
    assert result.attempts == 3
    assert sleeps == [3.0, 3.0]


@pytest.mark.asyncio
async def test_agent_returns_friendly_fallback_and_notifies_webhook_after_429_exhaustion() -> None:
    sleeps: list[float] = []
    webhook_posts: list[dict[str, Any]] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    def http_handler(request: httpx.Request) -> httpx.Response:
        webhook_posts.append({"url": str(request.url), "body": request.content.decode("utf-8")})
        return httpx.Response(200, json={"ok": True})

    settings = Settings(
        groq_api_key="test-key",
        fallback_webhook_url="https://alerts.example.com/hook",
        retry_max_attempts=3,
        retry_wait_ms=3000,
    )
    fake_groq = _fake_groq(
        [
            _make_rate_limit_error(),
            _make_rate_limit_error(),
            _make_rate_limit_error(),
        ]
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(http_handler)) as http_client:
        agent = VeritasPulseAgent(
            settings,
            groq_client=fake_groq,
            http_client=http_client,
            sleep_fn=fake_sleep,
        )
        norm = normalize_input({"senderId": "u-busy", "message": "Check this"})
        result = await agent.verify(norm)

    assert result.status == "busy"
    assert result.fallback is True
    assert result.analysis == FRIENDLY_BUSY_MESSAGE
    assert result.attempts == 3
    assert sleeps == [3.0, 3.0]
    assert len(webhook_posts) == 1
    assert "u-busy" in webhook_posts[0]["body"]


def test_fastapi_verify_accepts_json_and_multipart() -> None:
    settings = Settings(groq_api_key="test-key")
    fake_groq = _fake_groq(
        [
            _make_chat_response(content="JSON ok"),
            _make_chat_response(content="Multipart ok"),
        ]
    )
    agent = VeritasPulseAgent(settings, groq_client=fake_groq)
    app = create_app(settings=settings, agent=agent)
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["model"] == "openai/gpt-oss-120b"

    r_json = client.post(
        "/verify",
        json={"senderId": "json-user", "message": "Check https://example.com"},
    )
    assert r_json.status_code == 200
    assert r_json.json()["analysis"] == "JSON ok"
    assert r_json.json()["extracted_urls"] == ["https://example.com"]

    r_form = client.post(
        "/verify",
        data={"senderId": "form-user", "message": "Screenshot attached"},
        files={"attachment": ("scam.png", b"PNGDATA", "image/png")},
    )
    assert r_form.status_code == 200
    assert r_form.json()["has_image"] is True
    assert r_form.json()["analysis"] == "Multipart ok"
