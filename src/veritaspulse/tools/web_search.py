"""Web Search Tool using Tavily or Brave Search API, capped at 3 concise results."""

from __future__ import annotations

from typing import Any

import httpx

MAX_SEARCH_RESULTS = 3
MAX_SNIPPET_CHARS = 300


def _truncate_snippet(text: Any) -> str:
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) <= MAX_SNIPPET_CHARS:
        return cleaned
    return cleaned[: MAX_SNIPPET_CHARS - 3].rstrip() + "..."


async def web_search(
    query: str,
    *,
    tavily_api_key: str = "",
    brave_api_key: str = "",
    client: httpx.AsyncClient | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Search the web via Tavily (preferred) or Brave Search and return top 3 concise results."""
    clean_query = (query or "").strip()
    if not clean_query:
        return {"error": "Search query cannot be empty.", "results": []}

    if not tavily_api_key and not brave_api_key:
        return {
            "configured": False,
            "error": "No search API key configured (set TAVILY_API_KEY or BRAVE_SEARCH_API_KEY).",
            "results": [],
        }

    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_seconds)

    try:
        if tavily_api_key:
            resp = await http_client.post(
                "https://api.tavily.com/search",
                headers={"Authorization": f"Bearer {tavily_api_key}"},
                json={
                    "query": clean_query,
                    "max_results": MAX_SEARCH_RESULTS,
                    "search_depth": "basic",
                    "include_answer": True,
                    "include_raw_content": False,
                    "include_images": False,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            raw_results = data.get("results") or []
            concise = [
                {
                    "title": str(item.get("title") or "").strip(),
                    "url": str(item.get("url") or "").strip(),
                    "snippet": _truncate_snippet(item.get("content")),
                }
                for item in raw_results[:MAX_SEARCH_RESULTS]
            ]
            return {
                "provider": "tavily",
                "query": clean_query,
                "answer": _truncate_snippet(data.get("answer")) if data.get("answer") else None,
                "results": concise,
            }

        resp = await http_client.get(
            "https://api.search.brave.com/res/v1/web/search",
            headers={
                "Accept": "application/json",
                "X-Subscription-Token": brave_api_key,
            },
            params={"q": clean_query, "count": MAX_SEARCH_RESULTS},
        )
        resp.raise_for_status()
        data = resp.json()
        raw_results = (data.get("web") or {}).get("results") or []
        concise = [
            {
                "title": str(item.get("title") or "").strip(),
                "url": str(item.get("url") or "").strip(),
                "snippet": _truncate_snippet(item.get("description")),
            }
            for item in raw_results[:MAX_SEARCH_RESULTS]
        ]
        return {
            "provider": "brave",
            "query": clean_query,
            "answer": None,
            "results": concise,
        }
    except httpx.HTTPError as exc:
        return {
            "provider": "tavily" if tavily_api_key else "brave",
            "query": clean_query,
            "error": f"Web search request failed: {exc}",
            "results": [],
        }
    finally:
        if owns_client:
            await http_client.aclose()
