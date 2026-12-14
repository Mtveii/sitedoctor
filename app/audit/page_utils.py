"""Helpers shared by checkers that consume crawled pages."""
from __future__ import annotations


def select_root_page(pages: list | None, prefetched: object | None = None):
    """Pick the first usable crawled page, falling back to a prefetched one."""
    if not pages:
        return prefetched
    for page in pages:
        if getattr(page, "usable_html", False):
            return page
    for page in pages:
        status = getattr(page, "status_code", None)
        if status is not None and 200 <= status < 300 and not getattr(page, "error", None):
            return page
    return pages[0]
