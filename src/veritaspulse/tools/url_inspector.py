"""URL Inspector Tool: checks domain age (RDAP), redirects, suspicious TLDs, and SSL status."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import certifi
import httpx

SUSPICIOUS_TLDS = frozenset(
    {
        ".xyz",
        ".top",
        ".click",
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".zip",
        ".mov",
        ".club",
        ".icu",
        ".loan",
        ".buzz",
        ".work",
        ".cfd",
        ".sbs",
        ".vip",
    }
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "rb.gy",
        "cutt.ly",
        "ow.ly",
        "goo.gl",
        "shorturl.at",
        "buff.ly",
    }
)

MAX_REDIRECT_HOPS = 5


def _is_ip_host(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _registrable_domain(hostname: str) -> str:
    parts = [p for p in hostname.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname


def _check_ssl_sync(hostname: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    """Perform a live TLS handshake and inspect the peer certificate."""
    context = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                not_after = cert.get("notAfter")
                expires_in_days: int | None = None
                if isinstance(not_after, str):
                    try:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=timezone.utc
                        )
                        expires_in_days = (expiry - datetime.now(timezone.utc)).days
                    except ValueError:
                        expires_in_days = None

                issuer_parts = [
                    f"{k}={v}"
                    for rdn in cert.get("issuer", ())
                    for k, v in rdn
                    if k in {"organizationName", "commonName"}
                ]
                return {
                    "ssl_valid": True,
                    "ssl_status": "valid_certificate",
                    "tls_version": tls_sock.version(),
                    "issuer": ", ".join(issuer_parts) if issuer_parts else None,
                    "expires_in_days": expires_in_days,
                }
    except ssl.SSLCertVerificationError as exc:
        return {
            "ssl_valid": False,
            "ssl_status": "invalid_certificate",
            "ssl_error": str(exc),
        }
    except OSError as exc:
        return {
            "ssl_valid": False,
            "ssl_status": "tls_unreachable",
            "ssl_error": str(exc),
        }


async def inspect_url(
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    ssl_checker: Callable[[str, int, float], dict[str, Any]] = _check_ssl_sync,
    timeout_seconds: float = 6.0,
) -> dict[str, Any]:
    """Inspect a URL for suspicious TLDs, redirects, SSL certificate health, and RDAP age."""
    raw = (url or "").strip()
    if not raw:
        return {"valid_url": False, "error": "No URL provided."}

    candidate = raw if raw.lower().startswith(("http://", "https://")) else f"https://{raw}"
    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").lower()
    if not parsed.scheme or not hostname:
        return {"input": raw, "valid_url": False, "error": "Invalid URL format."}

    tld = f".{hostname.rsplit('.', 1)[-1]}" if "." in hostname else ""
    is_ip = _is_ip_host(hostname)
    subdomain_count = 0 if is_ip else max(0, len(hostname.split(".")) - 2)
    uses_https = parsed.scheme.lower() == "https"

    risk_flags: list[str] = []
    if not uses_https:
        risk_flags.append("insecure_http_scheme")
    if tld in SUSPICIOUS_TLDS:
        risk_flags.append(f"suspicious_tld:{tld}")
    if hostname in URL_SHORTENERS:
        risk_flags.append("url_shortener")
    if is_ip:
        risk_flags.append("ip_literal_host")
    if "xn--" in hostname:
        risk_flags.append("punycode_idn_domain")
    if subdomain_count >= 3:
        risk_flags.append("excessive_subdomains")
    if parsed.username or parsed.password:
        risk_flags.append("embedded_credentials_in_url")

    report: dict[str, Any] = {
        "input": raw,
        "valid_url": True,
        "normalized_url": parsed.geturl(),
        "hostname": hostname,
        "tld": tld or None,
        "uses_https": uses_https,
        "suspicious_tld": tld in SUSPICIOUS_TLDS,
        "is_url_shortener": hostname in URL_SHORTENERS,
        "is_ip_address": is_ip,
        "has_punycode": "xn--" in hostname,
        "excessive_subdomains": subdomain_count >= 3,
        "redirect_count": 0,
        "redirect_chain": [parsed.geturl()],
        "final_url": parsed.geturl(),
        "http_status": None,
        "ssl_status": "not_https" if not uses_https else "unchecked",
        "ssl_valid": None,
        "domain_created_at": None,
        "domain_age_days": None,
        "newly_registered_domain": None,
        "risk_flags": risk_flags,
    }

    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_seconds)

    try:
        current_url = parsed.geturl()
        for _ in range(MAX_REDIRECT_HOPS):
            try:
                resp = await http_client.head(current_url, follow_redirects=False)
                if resp.status_code in {405, 501}:
                    resp = await http_client.get(current_url, follow_redirects=False)
                report["http_status"] = resp.status_code
                if 300 <= resp.status_code < 400 and resp.headers.get("location"):
                    next_url = urljoin(current_url, resp.headers["location"])
                    report["redirect_chain"].append(next_url)
                    report["redirect_count"] += 1
                    report["final_url"] = next_url
                    current_url = next_url
                else:
                    break
            except httpx.HTTPError as exc:
                report["redirect_error"] = str(exc)
                break

        final_parsed = urlparse(report["final_url"])
        final_host = (final_parsed.hostname or hostname).lower()
        final_port = final_parsed.port or 443
        if final_parsed.scheme.lower() == "https":
            ssl_info = await asyncio.to_thread(ssl_checker, final_host, final_port, timeout_seconds)
            report.update(ssl_info)
            if ssl_info.get("ssl_valid") is False:
                risk_flags.append(f"ssl_issue:{ssl_info.get('ssl_status')}")
        else:
            report["ssl_valid"] = False
            report["ssl_status"] = "downgraded_or_insecure_http"
            if "insecure_http_scheme" not in risk_flags:
                risk_flags.append("insecure_final_http")

        if not _is_ip_host(final_host):
            reg_domain = _registrable_domain(final_host)
            try:
                rdap_resp = await http_client.get(
                    f"https://rdap.org/domain/{reg_domain}",
                    follow_redirects=True,
                )
                if rdap_resp.status_code == 200:
                    rdap_data = rdap_resp.json()
                    for event in rdap_data.get("events", []):
                        if event.get("eventAction") == "registration" and event.get("eventDate"):
                            created_str = str(event["eventDate"])
                            report["domain_created_at"] = created_str
                            try:
                                created_dt = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                                age_days = (datetime.now(timezone.utc) - created_dt).days
                                report["domain_age_days"] = age_days
                                report["newly_registered_domain"] = age_days < 30
                                if age_days < 30:
                                    risk_flags.append("newly_registered_domain_<30d")
                            except ValueError:
                                pass
                            break
            except (httpx.HTTPError, ValueError) as exc:
                report["rdap_error"] = str(exc)
    finally:
        if owns_client:
            await http_client.aclose()

    return report
