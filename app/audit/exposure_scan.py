"""Passive detection of public repository and VCS exposure signals in HTML."""
from __future__ import annotations

import re
from typing import Any

GITHUB_HTTP = re.compile(
    r"https?://(?:www\.)?github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?",
    re.IGNORECASE,
)
GITHUB_SSH = re.compile(
    r"git@github\.com:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", re.IGNORECASE
)
OTHER_HOSTING = re.compile(
    r"https?://(?:www\.)?(?:gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?",
    re.IGNORECASE,
)
GIT_PATH = re.compile(r"/\.git/(?:HEAD|config|index|objects)", re.IGNORECASE)


def scan_repository_exposure(pages: list | None) -> dict[str, Any]:
    """Report repository links and VCS paths found in served HTML.

    A public repository link is a signal for review, not proof of a leak.
    """
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    checked = 0

    for page in pages or []:
        text = getattr(page, "text", "") or ""
        if not text:
            continue
        checked += 1
        page_url = str(getattr(page, "url", ""))
        patterns = (
            ("github_http", GITHUB_HTTP, "Ссылка на GitHub-репозиторий в HTML"),
            ("github_ssh", GITHUB_SSH, "SSH-адрес GitHub-репозитория в HTML"),
            ("other_hosting", OTHER_HOSTING, "Ссылка на репозиторий GitLab/Bitbucket в HTML"),
            ("git_path", GIT_PATH, "Упоминание служебного пути .git в HTML"),
        )
        for kind, pattern, title in patterns:
            match = pattern.search(text)
            if match is None:
                continue
            if kind in seen:
                continue
            seen.add(kind)
            findings.append({
                "category": "exposure",
                "severity": "low" if kind != "git_path" else "medium",
                "title": title,
                "evidence": f"page={page_url}; type={kind}; значение не выводится",
                "confidence": "medium",
                "confirmed": False,
            })

    return {
        "checked": checked,
        "findings": findings,
        "note": (
            "Только HTML полученных страниц. Приватность репозитория и содержимое "
            "закрытых файлов не проверяются; это сигнал для ручной проверки."
        ),
    }
