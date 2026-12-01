"""Tool JSON schemas and execution dispatcher for the Groq AI Agent."""

from __future__ import annotations

import json
from typing import Any

import httpx

from veritaspulse.config import Settings
from veritaspulse.tools.fact_check import fact_check_claim
from veritaspulse.tools.url_inspector import inspect_url
from veritaspulse.tools.web_search import web_search

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "web_search",
            "description": "Search the web (Tavily or Brave) for recent news, scam reports, or corroborating evidence. Returns top 3 concise results.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Concise search query to verify a claim, entity, or scam.",
                    }
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "url_inspector",
            "description": "Inspect a URL for domain registration age (RDAP), HTTP redirects, suspicious TLDs, URL shorteners, and live TLS/SSL certificate status.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "The full URL or domain to inspect.",
                    }
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fact_check",
            "description": "Query Google Fact Check Tools API for published fact-checks on a claim or rumor.",
            "parameters": {
                "type": "object",
                "properties": {
                    "claim_query": {
                        "type": "string",
                        "description": "Concise claim or topic keywords to query in Google Fact Check Tools API.",
                    }
                },
                "required": ["claim_query"],
            },
        },
    },
]


class ToolExecutor:
    """Executes named agent tools using configured API keys and a shared HTTP client."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._http_client = http_client

    async def execute(self, name: str, raw_arguments: str | dict[str, Any]) -> str:
        """Parse tool arguments, run the matching tool, and return serialized JSON."""
        if isinstance(raw_arguments, str):
            try:
                args = json.loads(raw_arguments) if raw_arguments.strip() else {}
            except json.JSONDecodeError as exc:
                return json.dumps({"error": f"Invalid JSON tool arguments: {exc}"})
        else:
            args = raw_arguments

        if name == "web_search":
            result = await web_search(
                str(args.get("query") or ""),
                tavily_api_key=self._settings.tavily_api_key,
                brave_api_key=self._settings.brave_search_api_key,
                client=self._http_client,
                timeout_seconds=self._settings.http_timeout_seconds,
            )
            return json.dumps(result)

        if name == "url_inspector":
            result = await inspect_url(
                str(args.get("url") or ""),
                client=self._http_client,
                timeout_seconds=min(self._settings.http_timeout_seconds, 6.0),
            )
            return json.dumps(result)

        if name == "fact_check":
            result = await fact_check_claim(
                str(args.get("claim_query") or ""),
                api_key=self._settings.google_fact_check_api_key,
                client=self._http_client,
                timeout_seconds=self._settings.http_timeout_seconds,
            )
            return json.dumps(result)

        return json.dumps({"error": f"Unknown tool: {name}"})
