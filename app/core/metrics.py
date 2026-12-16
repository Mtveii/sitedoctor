"""Simple in-process metrics and structured log helpers."""
from __future__ import annotations

import json
import logging
import time
from typing import Any

logger = logging.getLogger(__name__)
_COUNTERS: dict[str, int] = {}
_TIMINGS: dict[str, list[float]] = {}


def increment(name: str, value: int = 1) -> None:
    _COUNTERS[name] = _COUNTERS.get(name, 0) + value


def observe_duration(name: str, seconds: float) -> None:
    _TIMINGS.setdefault(name, []).append(round(seconds, 3))
    _TIMINGS[name] = _TIMINGS[name][-100:]


def snapshot() -> dict[str, Any]:
    return {
        "counters": dict(_COUNTERS),
        "timings": {
            name: {
                "count": len(values),
                "last": values[-1] if values else None,
                "avg": round(sum(values) / len(values), 3) if values else None,
            }
            for name, values in _TIMINGS.items()
        },
        "timestamp": time.time(),
    }


def log_event(event: str, **fields: Any) -> None:
    """Log without values from .env-like secrets: callers must pass safe fields."""
    payload = {"event": event, **fields}
    safe = {
        key: ("<redacted>" if "secret" in key or "token" in key or "password" in key else value)
        for key, value in payload.items()
    }
    logger.info(json.dumps(safe, ensure_ascii=False, default=str))
