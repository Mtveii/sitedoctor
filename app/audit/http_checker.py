"""HTTP availability, redirect and TLS checks."""
from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from app.audit.tls_checker import inspect_tls
from app.core.security import SecurityValidator

MAX_CONTENT_BYTES = 2 * 1024 * 1024
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class HTTPCheckerError(Exception):
    pass


@dataclass
class FetchedPage:
    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    text: str
    content_length: int
    elapsed_ms: float
    redirect_chain: list[str]


async def safe_fetch(
    url: str,
    timeout: float = 15.0,
    max_redirects: int = 5,
) -> httpx.Response:
    """Fetch a URL while validating every redirect hop against SSRF rules."""
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
        verify=True,
    ) as client:
        current = url
        history: list[str] = []
        for _ in range(max_redirects + 1):
            SecurityValidator.validate_redirect_target(url, current, len(history))
            response = await client.get(current)
            if response.status_code in REDIRECT_STATUSES:
                location = response.headers.get("location")
                if not location:
                    response._history_urls = history  # type: ignore[attr-defined]
                    return response
                target = urljoin(str(response.url), location)
                SecurityValidator.validate_redirect_target(
                    url, target, len(history) + 1, max_redirects
                )
                history.append(str(response.url))
                current = target
                continue
            response._history_urls = history  # type: ignore[attr-defined]
            return response
    raise HTTPCheckerError("Too many redirects")


class HTTPChecker:
    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout

    async def _request(self, url: str) -> httpx.Response:
        return await safe_fetch(url, timeout=self.timeout)

    async def check(
        self,
        url: str,
        prefetched: Any = None,
        fetcher: Any = None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "url": url,
            "final_url": url,
            "status_code": None,
            "connection_time_ms": None,
            "response_time_ms": None,
            "redirect_chain": [],
            "redirect_analysis": {},
            "https_available": False,
            "certificate_valid": None,
            "certificate_days_remaining": None,
            "tls": {},
            "set_cookies": [],
            "headers": {},
            "errors": [],
        }
        try:
            parsed = urlparse(url)
            https_url = (
                url if parsed.scheme == "https"
                else url.replace("http://", "https://", 1)
            )
            try:
                if fetcher is not None:
                    probe = await fetcher.fetch(https_url)
                    result["https_available"] = (
                        probe.status_code is not None and probe.status_code < 500
                    )
                else:
                    probe = await safe_fetch(https_url, timeout=self.timeout)
                    result["https_available"] = probe.status_code < 500
            except Exception as exc:
                result["errors"].append(f"HTTPS check failed: {exc}")

            response = prefetched if prefetched is not None else await self._request(url)
            final_url = str(getattr(response, "final_url", getattr(response, "url", url)))
            elapsed = getattr(response, "elapsed", None)
            result["status_code"] = response.status_code
            result["final_url"] = final_url
            chain = list(getattr(response, "redirect_chain", []))
            if not chain:
                chain = getattr(response, "_history_urls", []) + [final_url]
            result["redirect_chain"] = chain
            result["response_time_ms"] = (
                elapsed.total_seconds() * 1000
                if elapsed is not None
                else getattr(response, "elapsed_ms", None) or 0
            )
            result["headers"] = dict(response.headers)
            result["set_cookies"] = list(getattr(response, "set_cookies", []) or [])

            original = urlparse(url)
            final = urlparse(final_url)
            result["redirect_analysis"] = {
                "hop_count": max(0, len(chain) - 1),
                "http_to_https": original.scheme == "http" and final.scheme == "https",
                "www_to_non_www": (
                    (original.netloc or "").lower().startswith("www.")
                    and not (final.netloc or "").lower().startswith("www.")
                ),
                "non_www_to_www": (
                    not (original.netloc or "").lower().startswith("www.")
                    and (final.netloc or "").lower().startswith("www.")
                ),
                "loop": "loop" in str(
                    getattr(response, "error", None) or ""
                ).lower(),
            }

            raw_content = getattr(response, "content", None)
            content_length = (
                len(raw_content)
                if raw_content is not None
                else getattr(response, "content_length", 0)
            )
            if content_length > MAX_CONTENT_BYTES:
                result["errors"].append(
                    f"Response exceeds the analysis size threshold ({content_length} bytes)"
                )
            elif getattr(response, "text", "") is not None:
                result["_fetched_page"] = FetchedPage(
                    url=url,
                    final_url=final_url,
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    text=response.text,
                    content_length=content_length,
                    elapsed_ms=result["response_time_ms"],
                    redirect_chain=chain,
                )

            if final.scheme == "https":
                tls = inspect_tls(
                    final.hostname or "", final.port or 443, timeout=5.0
                )
                result["tls"] = tls
                result["certificate_valid"] = tls.get("certificate_valid")
                result["certificate_days_remaining"] = tls.get(
                    "certificate_days_remaining"
                )
                result["errors"].extend(str(item) for item in tls.get("errors", []))
            else:
                result["https_available"] = False
        except ssl.SSLError as exc:
            result["errors"].append(f"TLS error: {exc}")
        except Exception as exc:
            result["errors"].append(str(exc))
            result["status_code"] = None
        return result
