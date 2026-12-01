"""Tests for URL Inspector, Web Search, and Fact Check tools."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from veritaspulse.tools.fact_check import fact_check_claim
from veritaspulse.tools.url_inspector import inspect_url
from veritaspulse.tools.web_search import web_search


@pytest.mark.asyncio
async def test_inspect_url_checks_tld_redirects_ssl_and_rdap() -> None:
    recent_reg = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "http://bit.ly/scam":
            return httpx.Response(301, headers={"Location": "https://claim-prize.xyz/login"})
        if url == "https://claim-prize.xyz/login":
            return httpx.Response(200)
        if url == "https://rdap.org/domain/claim-prize.xyz":
            return httpx.Response(
                200,
                json={"events": [{"eventAction": "registration", "eventDate": recent_reg}]},
            )
        return httpx.Response(404)

    def fake_ssl(host: str, port: int, timeout: float) -> dict:
        return {"ssl_valid": True, "ssl_status": "valid_certificate", "expires_in_days": 80}

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await inspect_url(
            "http://bit.ly/scam",
            client=client,
            ssl_checker=fake_ssl,
        )

    assert report["valid_url"] is True
    assert report["is_url_shortener"] is True
    assert report["redirect_count"] == 1
    assert report["final_url"] == "https://claim-prize.xyz/login"
    assert report["ssl_valid"] is True
    assert report["newly_registered_domain"] is True
    assert "url_shortener" in report["risk_flags"]
    assert "newly_registered_domain_<30d" in report["risk_flags"]


@pytest.mark.asyncio
async def test_web_search_tavily_caps_at_3_results() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer tvly-test"
        return httpx.Response(
            200,
            json={
                "answer": "Short summary",
                "results": [
                    {"title": f"R{i}", "url": f"https://ex.com/{i}", "content": "snippet " * 80}
                    for i in range(5)
                ],
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await web_search("test claim", tavily_api_key="tvly-test", client=client)

    assert res["provider"] == "tavily"
    assert res["answer"] == "Short summary"
    assert len(res["results"]) == 3
    assert len(res["results"][0]["snippet"]) <= 300


@pytest.mark.asyncio
async def test_web_search_brave_caps_at_3_results() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-subscription-token"] == "brave-test"
        assert request.url.params["count"] == "3"
        return httpx.Response(
            200,
            json={
                "web": {
                    "results": [
                        {"title": f"B{i}", "url": f"https://b.com/{i}", "description": "desc"}
                        for i in range(4)
                    ]
                }
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await web_search("brave claim", brave_api_key="brave-test", client=client)

    assert res["provider"] == "brave"
    assert len(res["results"]) == 3


@pytest.mark.asyncio
async def test_fact_check_claim_returns_concise_reviews() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["key"] == "gfc-test"
        assert request.url.params["pageSize"] == "3"
        return httpx.Response(
            200,
            json={
                "claims": [
                    {
                        "text": "Claim text",
                        "claimant": "Social media",
                        "claimDate": "2026-01-01T00:00:00Z",
                        "claimReview": [
                            {
                                "publisher": {"name": "Snopes"},
                                "textualRating": "False",
                                "title": "No, this is false",
                                "url": "https://snopes.com/example",
                            }
                        ],
                    }
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await fact_check_claim("moon is cheese", api_key="gfc-test", client=client)

    assert len(res["claims"]) == 1
    assert res["claims"][0]["publisher"] == "Snopes"
    assert res["claims"][0]["rating"] == "False"
