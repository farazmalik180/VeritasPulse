"""Input normalization for incoming messages, URLs, sender IDs, and image attachments."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

URL_REGEX = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)
MAX_EXTRACTED_URLS = 10


class ImageAttachment(BaseModel):
    """Metadata for an attached or linked image."""

    filename: str | None = None
    content_type: str | None = None
    size_bytes: int | None = None
    url: str | None = None


class NormalizedInput(BaseModel):
    """Normalized payload safe for Groq free-tier TPM limits."""

    sender_id: str
    normalized_text: str
    urls: list[str] = Field(default_factory=list)
    has_image: bool = False
    image_attachment: ImageAttachment | None = None
    original_length: int = 0
    was_truncated: bool = False
    received_at: str


def _first_non_empty_str(*candidates: Any) -> str:
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
    return ""


def _extract_urls(raw_text: str, explicit_url: Any, explicit_urls: Any) -> list[str]:
    found: list[str] = []
    if isinstance(explicit_url, str) and explicit_url.strip():
        found.append(explicit_url.strip())
    if isinstance(explicit_urls, list):
        for item in explicit_urls:
            if isinstance(item, str) and item.strip():
                found.append(item.strip())
    for match in URL_REGEX.findall(raw_text):
        cleaned = match.rstrip(".,;:!?")
        if cleaned:
            found.append(cleaned)

    deduped: list[str] = []
    seen: set[str] = set()
    for url in found:
        if url not in seen:
            seen.add(url)
            deduped.append(url)
        if len(deduped) >= MAX_EXTRACTED_URLS:
            break
    return deduped


def normalize_input(
    payload: dict[str, Any],
    *,
    max_chars: int = 1500,
    attachment: ImageAttachment | None = None,
) -> NormalizedInput:
    """Extract sender ID, text, URLs, and image info, trimming text to `max_chars`."""
    body = payload.get("body") if isinstance(payload.get("body"), dict) else payload

    raw_text = _first_non_empty_str(
        body.get("message"),
        body.get("text"),
        body.get("content"),
        body.get("caption"),
        body.get("query"),
    )

    chat = body.get("chat") if isinstance(body.get("chat"), dict) else {}
    sender_obj = body.get("sender") if isinstance(body.get("sender"), dict) else {}
    sender_id = _first_non_empty_str(
        body.get("senderId"),
        body.get("sender_id"),
        body.get("userId"),
        body.get("user_id"),
        body.get("from"),
        chat.get("id"),
        sender_obj.get("id"),
    ) or "anonymous"

    urls = _extract_urls(raw_text, body.get("url"), body.get("urls"))

    image_url = _first_non_empty_str(
        body.get("imageUrl"),
        body.get("image_url"),
        body.get("attachmentUrl"),
        body.get("attachment_url"),
    )
    resolved_attachment = attachment
    if resolved_attachment is None and image_url:
        resolved_attachment = ImageAttachment(url=image_url)
    elif resolved_attachment is not None and image_url and not resolved_attachment.url:
        resolved_attachment = resolved_attachment.model_copy(update={"url": image_url})

    has_image = resolved_attachment is not None
    original_length = len(raw_text)
    normalized_text = raw_text[:max_chars]

    return NormalizedInput(
        sender_id=sender_id,
        normalized_text=normalized_text,
        urls=urls,
        has_image=has_image,
        image_attachment=resolved_attachment,
        original_length=original_length,
        was_truncated=original_length > max_chars,
        received_at=datetime.now(timezone.utc).isoformat(),
    )
