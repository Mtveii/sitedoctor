"""Shared HTTP fetcher with caching, redirect validation and bounded concurrency."""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Self
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from app.core.security import SecurityValidator, URLValidationError

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


@dataclass
class FetchedResource:
    url: str
    final_url: str
    status_code: int | None
    content: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content_length: int = 0
    elapsed_ms: float | None = None
    redirect_chain: list[str] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list)
    error: str | None = None
    truncated: bool = False

    @property
    def usable_html(self) -> bool:
        return (
            self.status_code is not None
            and 200 <= self.status_code < 300
            and "html" in self.headers.get("content-type", "").lower()
            and self.error is None
        )


class Fetcher:
    def __init__(
        self,
        timeout: float = 15.0,
        max_content_length: int = 2 * 1024 * 1024,
        max_redirects: int = 5,
        concurrency: int = 6,
        user_agent: str = "SiteDoctor/1.0 (site audit bot)",
    ) -> None:
        self.timeout = timeout
        self.max_content_length = max_content_length
        self.max_redirects = max_redirects
        self.concurrency = max(1, concurrency)
        self.user_agent = user_agent
        self.cache: dict[str, FetchedResource] = {}
        self._semaphore = asyncio.Semaphore(self.concurrency)
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> Self:
        self._client = self._new_client()
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _new_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout),
            follow_redirects=False,
            headers={"User-Agent": self.user_agent},
            limits=httpx.Limits(
                max_connections=self.concurrency,
                max_keepalive_connections=self.concurrency,
            ),
            verify=True,
        )

    @staticmethod
    def normalize(url: str) -> str:
        """Canonical cache/dedup key: lowercase host, no fragment, one trailing slash."""
        parsed = urlparse(url.strip())
        if not parsed.scheme or not parsed.netloc:
            return url.strip()
        try:
            port = parsed.port
        except ValueError:
            port = None
        host = parsed.hostname or ""
        netloc = host.lower() if port is None else f"{host.lower()}:{port}"
        path = parsed.path or "/"
        if path != "/":
            path = path.rstrip("/") or "/"
        return urlunparse((parsed.scheme.lower(), netloc, path, "", parsed.query, ""))

    async def fetch(self, url: str, client: httpx.AsyncClient | None = None) -> FetchedResource:
        key = self.normalize(url)
        cached = self.cache.get(key)
        if cached is not None:
            return cached
        async with self._semaphore:
            cached = self.cache.get(key)
            if cached is not None:
                return cached
            if client is not None:
                return await self._fetch_with(client, url, key)
            if self._client is not None:
                return await self._fetch_with(self._client, url, key)
            async with self._new_client() as temporary:
                return await self._fetch_with(temporary, url, key)

    async def _failed(self, key: str, url: str, error: str) -> FetchedResource:
        resource = FetchedResource(
            url=url, final_url=url, status_code=None, error=error
        )
        self.cache[key] = resource
        return resource

    async def _fetch_with(
        self, client: httpx.AsyncClient, url: str, key: str
    ) -> FetchedResource:
        try:
            current = SecurityValidator.normalize_url(url)
        except (URLValidationError, ValueError) as exc:
            return await self._failed(key, url, f"Invalid URL: {exc}")

        started = time.monotonic()
        history: list[str] = []
        visited_hops: set[str] = set()
        for _ in range(self.max_redirects + 1):
            hop_key = self.normalize(current)
            if hop_key in visited_hops:
                return await self._failed(key, url, "Redirect loop detected")
            visited_hops.add(hop_key)
            try:
                SecurityValidator.validate_redirect_target(url, current, len(history))
            except (URLValidationError, ValueError) as exc:
                return await self._failed(key, url, f"Unsafe target: {exc}")
            try:
                response = await client.get(current)
            except httpx.HTTPError as exc:
                return await self._failed(key, url, f"Fetch failed: {exc}")

            location = response.headers.get("location")
            if response.status_code in REDIRECT_STATUSES and location:
                target = urljoin(str(response.url), location)
                try:
                    SecurityValidator.validate_redirect_target(
                        url, target, len(history) + 1, self.max_redirects
                    )
                except (URLValidationError, ValueError) as exc:
                    return await self._failed(key, url, f"Unsafe redirect: {exc}")
                history.append(str(response.url))
                current = target
                continue

            content = response.content
            content_length = len(content)
            truncated = content_length > self.max_content_length
            resource = FetchedResource(
                url=url,
                final_url=str(response.url),
                status_code=response.status_code,
                content=b"" if truncated else content,
                headers=dict(response.headers),
                set_cookies=list(response.headers.get_list("set-cookie")),
                text="" if truncated else response.text,
                content_length=content_length,
                elapsed_ms=(time.monotonic() - started) * 1000,
                redirect_chain=[*history, str(response.url)],
                truncated=truncated,
                error="Response exceeds max_content_length" if truncated else None,
            )
            self.cache[key] = resource
            self.cache[self.normalize(resource.final_url)] = resource
            return resource

        return await self._failed(key, url, "Too many redirects")
