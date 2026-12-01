"""Fact Check Tool using the Google Fact Check Tools API."""

from __future__ import annotations

from typing import Any

import httpx

GOOGLE_FACT_CHECK_ENDPOINT = "https://factchecktools.googleapis.com/v1alpha1/claims:search"
MAX_FACT_CHECKS = 3


async def fact_check_claim(
    claim_query: str,
    *,
    api_key: str = "",
    client: httpx.AsyncClient | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Query Google Fact Check Tools API for published fact-checks matching `claim_query`."""
    clean_query = (claim_query or "").strip()
    if not clean_query:
        return {"error": "Fact check query cannot be empty.", "claims": []}

    if not api_key:
        return {
            "configured": False,
            "error": "GOOGLE_FACT_CHECK_API_KEY is not configured.",
            "claims": [],
        }

    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_seconds)

    try:
        resp = await http_client.get(
            GOOGLE_FACT_CHECK_ENDPOINT,
            params={"query": clean_query, "pageSize": MAX_FACT_CHECKS, "key": api_key},
        )
        resp.raise_for_status()
        data = resp.json()
        raw_claims = data.get("claims") or []
        concise_claims: list[dict[str, Any]] = []
        for item in raw_claims[:MAX_FACT_CHECKS]:
            reviews = item.get("claimReview") or []
            first_review = reviews[0] if reviews else {}
            publisher = first_review.get("publisher") or {}
            concise_claims.append(
                {
                    "text": item.get("text"),
                    "claimant": item.get("claimant"),
                    "claim_date": item.get("claimDate"),
                    "publisher": publisher.get("name") or publisher.get("site"),
                    "rating": first_review.get("textualRating"),
                    "title": first_review.get("title"),
                    "url": first_review.get("url"),
                }
            )
        return {
            "query": clean_query,
            "claims": concise_claims,
        }
    except httpx.HTTPError as exc:
        return {
            "query": clean_query,
            "error": f"Google Fact Check API request failed: {exc}",
            "claims": [],
        }
    finally:
        if owns_client:
            await http_client.aclose()
