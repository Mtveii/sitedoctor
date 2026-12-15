"""Bounded site crawler with robots.txt support and priority ordering."""
from __future__ import annotations

import heapq
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup

from app.audit.fetcher import FetchedResource, Fetcher
from app.core.security import SecurityValidator, URLValidationError

MAX_LINKS_PER_PAGE = 50
SKIP_PREFIXES = ("#", "mailto:", "tel:", "javascript:", "data:")


@dataclass
class PageResult:
    url: str
    final_url: str
    status_code: int | None
    headers: dict[str, str]
    text: str
    content_length: int
    redirect_chain: list[str]
    depth: int
    error: str | None = None
    links: list[str] = field(default_factory=list)
    raw_links: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, object]:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "depth": self.depth,
            "content_length": self.content_length,
            "error": self.error,
            "internal_links_found": len(self.links),
        }


@dataclass
class CrawlResult:
    pages: list[PageResult] = field(default_factory=list)
    failed: list[PageResult] = field(default_factory=list)
    truncated: bool = False
    skipped_reason: str | None = None
    skipped: list[str] = field(default_factory=list)
    pages_discovered: int = 0
    internal_links_found: int = 0
    external_links_found: int = 0
    resources_found: int = 0
    robots_respected: bool = False


class Crawler:
    def __init__(
        self,
        fetcher: Fetcher,
        max_pages: int = 5,
        max_depth: int = 3,
        respect_robots: bool = True,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.fetcher = fetcher
        self.max_pages = max(1, max_pages)
        self.max_depth = max(0, max_depth)
        self.respect_robots = respect_robots
        self.timeout_seconds = timeout_seconds

    async def crawl(self, url: str, progress=None) -> CrawlResult:
        result = CrawlResult()
        try:
            SecurityValidator.normalize_url(url)
        except (URLValidationError, ValueError) as exc:
            result.skipped.append(f"Недопустимый URL: {exc}")
            return result

        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            result.skipped.append("Не удалось определить корневой адрес")
            return result
        root_netloc = (parsed.netloc or "").lower()
        base = f"{parsed.scheme}://{parsed.netloc}"
        root_key = Fetcher.normalize(url)

        robots = await self.fetcher.fetch(f"{base}/robots.txt")
        robots_parser: RobotFileParser | None = None
        if self.respect_robots and robots.status_code == 200 and robots.text:
            robots_parser = RobotFileParser()
            robots_parser.parse(robots.text.splitlines())
        result.robots_respected = robots_parser is not None

        queue: list[tuple[int, int, int, str, str]] = []
        queued: set[tuple[str, str]] = set()
        counter = 0

        def enqueue(target: str, kind: str, depth: int, priority: int) -> None:
            nonlocal counter
            key_url = Fetcher.normalize(target)
            key = (key_url, kind)
            if not key_url or key in queued:
                return
            queued.add(key)
            counter += 1
            heapq.heappush(queue, (priority, depth, counter, key_url, kind))

        enqueue(root_key, "page", 0, 0)
        deadline = time.monotonic() + self.timeout_seconds
        visited: set[str] = set()
        attempted = 0

        if progress is not None:
            await progress("🌐 Обхожу внутренние страницы...")

        while queue and attempted < self.max_pages:
            if time.monotonic() >= deadline:
                result.truncated = True
                result.skipped_reason = "Исчерпан лимит времени на обход"
                break
            _, depth, _, page_url, kind = heapq.heappop(queue)
            if kind != "page":
                if kind == "resource":
                    result.resources_found += 1
                else:
                    result.external_links_found += 1
                continue
            if page_url in visited:
                continue
            visited.add(page_url)

            if robots_parser is not None:
                target_path = urlparse(page_url)
                path = target_path.path or "/"
                if target_path.query:
                    path = f"{path}?{target_path.query}"
                if not robots_parser.can_fetch("*", path):
                    result.skipped.append(f"robots.txt запрещает {page_url}")
                    continue

            resource = await self.fetcher.fetch(page_url)
            attempted += 1
            page = PageResult(
                url=page_url,
                final_url=resource.final_url,
                status_code=resource.status_code,
                headers=resource.headers,
                text=resource.text,
                content_length=resource.content_length,
                redirect_chain=resource.redirect_chain,
                depth=depth,
                error=resource.error,
            )
            if not resource.usable_html:
                result.failed.append(page)
                continue

            internal, resources, external, raw_internal = self._extract_links(
                resource, root_netloc
            )
            page.links = internal
            page.raw_links = raw_internal
            result.pages.append(page)
            result.internal_links_found += len(internal)

            if depth >= self.max_depth:
                continue
            for link in internal[:MAX_LINKS_PER_PAGE]:
                enqueue(link, "page", depth + 1, 1)
            for item in resources[:MAX_LINKS_PER_PAGE]:
                enqueue(item, "resource", depth + 1, 2)
            for item in external[:MAX_LINKS_PER_PAGE]:
                enqueue(item, "external", depth + 1, 3)

        pending_pages = sum(1 for entry in queued if entry[1] == "page")
        result.pages_discovered = max(pending_pages, len(visited))
        if queue and not result.truncated:
            result.truncated = True
            result.skipped_reason = (
                f"Достигнут лимит max_pages={self.max_pages} или max_depth={self.max_depth}; "
                f"не обойдено страниц: {pending_pages}"
            )
        return result

    @staticmethod
    def _extract_links(
        resource: FetchedResource, root_netloc: str
    ) -> tuple[list[str], list[str], list[str], list[str]]:
        soup = BeautifulSoup(resource.text, "html.parser")
        internal: list[str] = []
        raw_internal: list[str] = []
        resources: list[str] = []
        external: list[str] = []
        seen_internal: set[str] = set()

        for tag in soup.find_all("a", href=True):
            href = str(tag.get("href", "")).strip()
            if not href or href.lower().startswith(SKIP_PREFIXES):
                continue
            absolute = urljoin(resource.final_url, href)
            parsed = urlparse(absolute)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                continue
            if parsed.netloc.lower() == root_netloc:
                key = Fetcher.normalize(absolute)
                if key not in seen_internal:
                    seen_internal.add(key)
                    internal.append(key)
                    raw_internal.append(absolute)
            else:
                external.append(absolute)

        for tag in soup.find_all(["link", "script", "img"]):
            attribute = "src" if tag.name in ("script", "img") else "href"
            value = tag.get(attribute)
            if not value:
                continue
            absolute = urljoin(resource.final_url, str(value))
            parsed = urlparse(absolute)
            if parsed.scheme in ("http", "https") and parsed.netloc:
                resources.append(absolute)

        return internal, resources, external, raw_internal


def find_broken_internal_links(pages: list[PageResult]) -> list[dict[str, object]]:
    """Compare discovered internal links with fetched statuses and anchors."""
    statuses: dict[str, PageResult] = {}
    for page in pages:
        statuses[Fetcher.normalize(page.url)] = page

    broken: list[dict[str, object]] = []
    seen: set[str] = set()

    for page in pages:
        for raw in getattr(page, "raw_links", []) or []:
            parsed = urlparse(raw)
            fragment = parsed.fragment
            target = statuses.get(Fetcher.normalize(raw))
            if target is None or not fragment:
                continue
            if target.error or target.status_code is None or target.status_code >= 400:
                continue
            soup = BeautifulSoup(target.text or "", "html.parser")
            if soup.find(id=fragment) or soup.find(attrs={"name": fragment}):
                continue
            key = f"anchor:{Fetcher.normalize(page.url)}->{Fetcher.normalize(raw)}#{fragment}"
            if key in seen:
                continue
            seen.add(key)
            broken.append({
                "source_url": page.url,
                "url": raw,
                "reason": "missing_anchor",
                "status_code": target.status_code,
                "error": None,
            })

        for link in page.links:
            target = statuses.get(Fetcher.normalize(link))
            if target is None:
                continue
            if not (target.error or target.status_code is None or target.status_code >= 400):
                continue
            key = f"{Fetcher.normalize(page.url)}->{Fetcher.normalize(link)}"
            if key in seen:
                continue
            seen.add(key)
            entry: dict[str, object] = {
                "source_url": page.url,
                "url": link,
                "status_code": target.status_code,
                "error": target.error,
            }
            if len(target.redirect_chain) > 1:
                entry["redirect_chain"] = target.redirect_chain
            broken.append(entry)
    return broken
