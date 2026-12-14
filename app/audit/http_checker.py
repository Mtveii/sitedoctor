"""HTTP availability and basic response checks."""
import datetime
import ssl
from dataclasses import dataclass
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse, urljoin
import httpx
from app.core.security import SecurityValidator

MAX_CONTENT_BYTES = 2 * 1024 * 1024


class HTTPCheckerError(Exception):
    pass


@dataclass
class FetchedPage:
    url: str
    final_url: str
    status_code: int
    headers: Dict[str, str]
    text: str
    content_length: int
    elapsed_ms: float
    redirect_chain: List[str]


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
        history: List[str] = []
        for _ in range(max_redirects):
            SecurityValidator.validate_redirect_target(url, current, len(history))
            r = await client.get(current)
            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("location")
                if not loc:
                    r._history_urls = history  # type: ignore[attr-defined]
                    return r
                nxt = urljoin(str(r.url), loc)
                SecurityValidator.validate_redirect_target(url, nxt, len(history) + 1)
                history.append(str(r.url))
                current = nxt
                continue
            r._history_urls = history  # type: ignore[attr-defined]
            return r
        raise HTTPCheckerError("Too many redirects")


class HTTPChecker:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout

    async def _request(self, url: str) -> httpx.Response:
        return await safe_fetch(url, timeout=self.timeout)

    async def check(self, url: str, prefetched: Optional[FetchedPage] = None) -> Dict[str, Any]:
        result = {
            "url": url,
            "final_url": url,
            "status_code": None,
            "connection_time_ms": None,
            "response_time_ms": None,
            "redirect_chain": [],
            "https_available": False,
            "certificate_valid": None,
            "certificate_days_remaining": None,
            "headers": {},
            "errors": [],
        }
        try:
            # HTTPS availability
            parsed = urlparse(url)
            https_url = url
            if parsed.scheme == "http":
                https_url = url.replace("http://", "https://", 1)
            try:
                async with httpx.AsyncClient(timeout=httpx.Timeout(self.timeout), follow_redirects=False, verify=True) as c:
                    r = await c.get(https_url)
                    result["https_available"] = r.status_code < 500
            except Exception as e:
                result["https_available"] = False
                result["errors"].append(f"HTTPS check failed: {e}")

            r = prefetched if prefetched is not None else await self._request(url)
            final_url = str(getattr(r, "final_url", getattr(r, "url", url)))
            elapsed = getattr(r, "elapsed", None)
            result["status_code"] = r.status_code
            result["final_url"] = final_url
            result["redirect_chain"] = list(getattr(r, "redirect_chain", []))
            if not result["redirect_chain"]:
                result["redirect_chain"] = getattr(r, "_history_urls", []) + [final_url]
            result["response_time_ms"] = (
                elapsed.total_seconds() * 1000
                if elapsed is not None
                else getattr(r, "elapsed_ms", None) or 0
            )
            result["headers"] = dict(r.headers)

            raw_content = getattr(r, "content", None)
            content_len = (
                len(raw_content)
                if raw_content is not None
                else getattr(r, "content_length", 0)
            )
            if content_len > MAX_CONTENT_BYTES:
                result["errors"].append(
                    f"Response exceeds the analysis size threshold ({content_len} bytes)"
                )
            else:
                result["_fetched_page"] = FetchedPage(
                    url=url,
                    final_url=final_url,
                    status_code=r.status_code,
                    headers=dict(r.headers),
                    text=r.text,
                    content_length=content_len,
                    elapsed_ms=result["response_time_ms"],
                    redirect_chain=result["redirect_chain"],
                )
            # TLS info
            final_parsed = urlparse(final_url)
            if final_parsed.scheme == "https":
                try:
                    host = final_parsed.hostname or ""
                    port = final_parsed.port or 443
                    context = ssl.create_default_context()
                    import datetime
                    with ssl.create_connection((host, port), timeout=5) as sock:
                        with context.wrap_socket(sock, server_hostname=host) as ssock:
                            cert = ssock.getpeercert()
                            result["certificate_valid"] = True
                            not_after = cert.get("notAfter")
                            if not_after:
                                dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                                remaining = (dt - datetime.datetime.utcnow()).days
                                result["certificate_days_remaining"] = max(0, remaining)
                            else:
                                result["certificate_days_remaining"] = None
                except ssl.SSLCertVerificationError as tls_e:
                    result["certificate_valid"] = False
                    result["errors"].append(f"TLS error: {tls_e}")
                except Exception as tls_e:
                    result["errors"].append(f"TLS details unavailable: {tls_e}")
            else:
                result["https_available"] = False
        except Exception as e:
            result["errors"].append(str(e))
            result["status_code"] = None
        return result
