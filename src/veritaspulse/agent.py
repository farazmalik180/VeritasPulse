"""VeritasPulse AI Agent powered by Groq with tool calling, 429 retries, and fallback handling."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any

import groq
import httpx
from groq import AsyncGroq
from pydantic import BaseModel, Field

from veritaspulse.config import Settings
from veritaspulse.memory import WindowBufferMemory
from veritaspulse.normalizer import NormalizedInput
from veritaspulse.tools.registry import TOOL_DEFINITIONS, ToolExecutor

SYSTEM_PROMPT = """You are VeritasPulse, a concise global fact-checker and scam verifier.
Analyze incoming messages, URLs, and image attachment context for misinformation, phishing, or scam indicators.

Available tools:
1. url_inspector — checks domain age (RDAP), redirects, suspicious TLDs, shorteners, and live SSL status.
2. fact_check — queries Google Fact Check Tools API for published fact-checks.
3. web_search — searches the web (Tavily/Brave) and returns up to 3 concise results.

Rules:
- If the message contains any URL, ALWAYS call url_inspector on it first.
- If the message makes a factual claim, rumor, or suspicious offer, call fact_check and/or web_search.
- Never fabricate tool outputs, URLs, or sources.
- Respond concisely with: Verdict (Verified / Misleading / False / Likely Scam / Unverified), Risk Level (Low / Medium / High), Key Findings, URL/SSL Summary (if applicable), and Sources."""

FRIENDLY_BUSY_MESSAGE = (
    "VeritasPulse is temporarily busy due to free-tier AI quota limits. "
    "Please wait a few moments and try your verification request again."
)


class ToolTrace(BaseModel):
    """Record of a tool invocation during agent reasoning."""

    tool: str
    arguments: str
    result_preview: str


class VerificationResult(BaseModel):
    """Structured response returned by the VeritasPulse AI Agent."""

    status: str = "ok"
    sender_id: str
    analysis: str
    truncated_input: bool = False
    extracted_urls: list[str] = Field(default_factory=list)
    has_image: bool = False
    fallback: bool = False
    attempts: int = 1
    tool_calls: list[ToolTrace] = Field(default_factory=list)
    error: str | None = None


def _is_retryable_groq_error(exc: Exception) -> bool:
    if isinstance(exc, (groq.RateLimitError, groq.APIConnectionError, groq.APITimeoutError)):
        return True
    if isinstance(exc, groq.APIStatusError):
        return exc.status_code == 429 or exc.status_code >= 500
    return False


def _format_user_prompt(normalized: NormalizedInput) -> str:
    urls_text = ", ".join(normalized.urls) if normalized.urls else "None"
    image_desc = "No"
    if normalized.has_image and normalized.image_attachment:
        att = normalized.image_attachment
        details = [p for p in [att.filename, att.content_type, att.url] if p]
        image_desc = f"Yes ({', '.join(details)})" if details else "Yes"

    return (
        f"Sender ID: {normalized.sender_id}\n"
        f"Has Image Attachment: {image_desc}\n"
        f"Extracted URLs: {urls_text}\n"
        f"Message:\n{normalized.normalized_text or '(No text body provided)'}"
    )


class VeritasPulseAgent:
    """Orchestrates memory, Groq LLM calls, tools, 429 retries, and error fallback."""

    def __init__(
        self,
        settings: Settings,
        *,
        memory: WindowBufferMemory | None = None,
        groq_client: Any | None = None,
        http_client: httpx.AsyncClient | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.settings = settings
        self.memory = memory or WindowBufferMemory(window_length=settings.memory_window_length)
        self._http_client = http_client
        self._tool_executor = ToolExecutor(settings, http_client=http_client)
        self._sleep = sleep_fn
        self._groq_client = groq_client

    def _get_groq_client(self) -> Any:
        if self._groq_client is None:
            self._groq_client = AsyncGroq(
                api_key=self.settings.groq_api_key,
                max_retries=0,
            )
        return self._groq_client

    async def _call_groq_with_retry(self, messages: list[dict[str, Any]]) -> tuple[Any, int]:
        client = self._get_groq_client()
        last_exc: Exception | None = None
        wait_seconds = self.settings.retry_wait_ms / 1000.0

        for attempt in range(1, self.settings.retry_max_attempts + 1):
            try:
                response = await client.chat.completions.create(
                    model=self.settings.groq_model,
                    messages=messages,
                    tools=TOOL_DEFINITIONS,
                    tool_choice="auto",
                    temperature=self.settings.groq_temperature,
                    max_tokens=self.settings.groq_max_tokens,
                )
                return response, attempt
            except Exception as exc:
                last_exc = exc
                if attempt < self.settings.retry_max_attempts and _is_retryable_groq_error(exc):
                    await self._sleep(wait_seconds)
                    continue
                raise

        assert last_exc is not None
        raise last_exc

    async def _dispatch_fallback_alert(
        self,
        *,
        sender_id: str,
        error_message: str,
    ) -> None:
        url = self.settings.fallback_webhook_url.strip()
        if not url:
            return

        payload = {
            "status": "busy",
            "message": FRIENDLY_BUSY_MESSAGE,
            "sender_id": sender_id,
            "error": error_message,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=5.0)
        try:
            await client.post(url, json=payload)
        except httpx.HTTPError:
            pass
        finally:
            if owns_client:
                await client.aclose()

    async def verify(self, normalized: NormalizedInput) -> VerificationResult:
        """Verify a normalized incoming message using Groq + tools, with 429 retry and fallback."""
        if not self.settings.groq_api_key and self._groq_client is None:
            return VerificationResult(
                status="unconfigured",
                sender_id=normalized.sender_id,
                analysis="GROQ_API_KEY is not configured. Add it to your .env file to enable live verification.",
                truncated_input=normalized.was_truncated,
                extracted_urls=normalized.urls,
                has_image=normalized.has_image,
                fallback=True,
                attempts=0,
                error="Missing GROQ_API_KEY",
            )

        user_prompt = _format_user_prompt(normalized)
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            *self.memory.get_messages(normalized.sender_id),
            {"role": "user", "content": user_prompt},
        ]

        total_attempts = 0
        tool_traces: list[ToolTrace] = []

        try:
            for _ in range(self.settings.max_agent_iterations):
                response, attempts_used = await self._call_groq_with_retry(messages)
                total_attempts += attempts_used
                choice = response.choices[0].message
                tool_calls = getattr(choice, "tool_calls", None) or []

                if not tool_calls:
                    final_text = (choice.content or "").strip() or "No verification summary generated."
                    self.memory.add_turn(normalized.sender_id, user_prompt, final_text)
                    return VerificationResult(
                        status="ok",
                        sender_id=normalized.sender_id,
                        analysis=final_text,
                        truncated_input=normalized.was_truncated,
                        extracted_urls=normalized.urls,
                        has_image=normalized.has_image,
                        fallback=False,
                        attempts=total_attempts,
                        tool_calls=tool_traces,
                    )

                serialized_tool_calls = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in tool_calls
                ]
                messages.append(
                    {
                        "role": "assistant",
                        "content": choice.content or "",
                        "tool_calls": serialized_tool_calls,
                    }
                )

                tool_outputs = await asyncio.gather(
                    *(
                        self._tool_executor.execute(tc.function.name, tc.function.arguments)
                        for tc in tool_calls
                    )
                )

                for tc, output in zip(tool_calls, tool_outputs, strict=True):
                    tool_traces.append(
                        ToolTrace(
                            tool=tc.function.name,
                            arguments=str(tc.function.arguments),
                            result_preview=output[:300],
                        )
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.function.name,
                            "content": output,
                        }
                    )

            fallback_msg = (
                "Verification reached the maximum tool-call steps without a final answer. "
                "Please narrow your claim or URL and try again."
            )
            return VerificationResult(
                status="incomplete",
                sender_id=normalized.sender_id,
                analysis=fallback_msg,
                truncated_input=normalized.was_truncated,
                extracted_urls=normalized.urls,
                has_image=normalized.has_image,
                fallback=True,
                attempts=total_attempts,
                tool_calls=tool_traces,
            )

        except Exception as exc:
            error_str = str(exc)
            is_retryable = _is_retryable_groq_error(exc)
            await self._dispatch_fallback_alert(
                sender_id=normalized.sender_id,
                error_message=error_str,
            )
            return VerificationResult(
                status="busy" if is_retryable else "error",
                sender_id=normalized.sender_id,
                analysis=(
                    FRIENDLY_BUSY_MESSAGE
                    if is_retryable
                    else f"VeritasPulse could not complete verification due to a configuration or API error: {error_str}"
                ),
                truncated_input=normalized.was_truncated,
                extracted_urls=normalized.urls,
                has_image=normalized.has_image,
                fallback=True,
                attempts=max(total_attempts, self.settings.retry_max_attempts if is_retryable else 1),
                tool_calls=tool_traces,
                error=error_str,
            )
