"""Opt-in, read-only probes for accidentally exposed configuration files."""
from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import urlparse

from app.audit.page_quality_checker import SECRET_PATTERNS

CONFIG_PATHS = (
    "/.env", "/.env.local", "/.env.production", "/config/.env",
    "/.git/config", "/.git/HEAD", "/.svn/entries", "/Dockerfile",
    "/docker-compose.yml", "/docker-compose.yaml", "/k8s/deployment.yaml",
    "/phpinfo.php", "/server-status", "/server-info", "/.htaccess",
    "/WEB-INF/web.xml", "/backup.zip", "/site.tar.gz", "/.DS_Store",
    "/composer.json", "/package.json", "/yarn.lock", "/Gemfile.lock",
    "/requirements.txt", "/go.mod", "/swagger.json", "/openapi.json",
    "/api-docs", "/actuator/env", "/actuator/health", "/trace", "/status",
)

DEFAULT_VALUE_SIGNALS = (
    ("debug_enabled", re.compile(r"(?im)^\s*APP_DEBUG\s*=\s*(?:true|1)\s*$")),
    ("default_password", re.compile(
        r"(?im)^\s*(?:DB_PASSWORD|PASSWORD|DB_PASS)\s*=\s*(?:root|password|admin|changeme)\s*$"
    )),
    ("default_secret", re.compile(
        r"(?im)^\s*(?:SECRET_KEY|APP_KEY|JWT_SECRET)\s*=\s*(?:changeme|secret|test)\w*\s*$"
    )),
)

MAX_ENV_KEYS = 40
ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def classify_path(path: str) -> str:
    lowered = path.lower()
    if ".env" in lowered:
        return "env"
    if "/.git" in lowered or "/.svn" in lowered:
        return "vcs"
    if any(word in lowered for word in ("backup", ".zip", ".tar")):
        return "backup"
    if any(word in lowered for word in ("docker", "k8s", "deploy", "composer", "requirements", "go.mod", "gemfile", "yarn")):
        return "infrastructure"
    if "actuator" in lowered or "trace" in lowered or "phpinfo" in lowered or "server-status" in lowered:
        return "debug_endpoint"
    return "other"


def parse_env_file(text: str) -> dict[str, Any]:
    keys: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip()
        if ENV_KEY_RE.fullmatch(key) and key not in keys:
            keys.append(key)
    signals = [
        name for name, pattern in DEFAULT_VALUE_SIGNALS if pattern.search(text)
    ]
    return {
        "keys": keys[:MAX_ENV_KEYS],
        "keys_truncated": len(keys) > MAX_ENV_KEYS,
        "signals": signals,
    }


async def probe_config_files(
    base_url: str,
    fetcher: Any,
    max_requests: int = 40,
    delay: float = 0.05,
) -> dict[str, Any]:
    """GET-only probes; never logs or returns secret values."""
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    exposed: list[dict[str, Any]] = []
    truncated = False

    for index, path in enumerate(CONFIG_PATHS):
        if index >= max_requests:
            truncated = True
            break
        target = f"{base}{path}"
        resource = await fetcher.fetch(target)
        if resource.status_code != 200 or not resource.content_length or resource.truncated:
            await asyncio.sleep(delay)
            continue

        entry: dict[str, Any] = {
            "path": path,
            "type": classify_path(path),
            "status": resource.status_code,
            "confidence": "high",
        }
        text = resource.text or ""
        if entry["type"] == "env":
            entry.update(parse_env_file(text))
        matched_types = sorted({
            name for name, pattern in SECRET_PATTERNS if pattern.search(text)
        })
        if matched_types:
            entry["secret_pattern_types"] = matched_types
        exposed.append(entry)
        await asyncio.sleep(delay)

    return {
        "enabled": True,
        "probed": min(len(CONFIG_PATHS), max_requests),
        "exposed": exposed,
        "truncated": truncated,
        "note": (
            "Только GET-пробы; значения не выводятся и не используются. "
            "Это косвенный признак конфигурации, не доказательство доступа к окружению."
        ),
    }
