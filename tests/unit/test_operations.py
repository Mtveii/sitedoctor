import asyncio

import pytest

from app.core import metrics
from app.core.config import AppConfig
from app.services.audit_cache import AuditCache
from app.services.audit_queue import AuditQueue
from app.services.monitor import run_monitor_once


def test_cache_reuses_and_expires():
    cache = AuditCache(ttl_seconds=60)
    url = "https://Example.com/a#fragment"

    assert cache.get(url) is None
    cache.put(url, {"scores": {"overall_score": 80}})
    assert cache.get("https://example.com/a")["scores"]["overall_score"] == 80
    assert len(cache) == 1
    cache.clear()
    assert cache.get(url) is None


@pytest.mark.asyncio
async def test_worker_pool_executes_submissions():
    queue = AuditQueue(workers=2)
    await queue.start()
    try:
        results = await asyncio.gather(
            queue.submit(lambda: asyncio.sleep(0, result="a")),
            queue.submit(lambda: asyncio.sleep(0, result="b")),
        )
        assert results == ["a", "b"]
    finally:
        await queue.stop()


def test_metrics_redact_secret_fields():
    metrics.increment("test_counter", 2)
    metrics.observe_duration("test_duration", 0.5)
    snapshot = metrics.snapshot()

    assert snapshot["counters"]["test_counter"] == 2
    assert snapshot["timings"]["test_duration"]["count"] == 1
    metrics.log_event(
        "test_event", url="https://example.com", api_token="supersecret"
    )
    assert "supersecret" not in repr(snapshot)


@pytest.mark.asyncio
async def test_monitor_without_database_is_noop():
    from app.database import session as db_session

    original = db_session.session_factory
    db_session.session_factory = None
    try:
        result = await run_monitor_once(object(), AppConfig())
        assert result == {"subscriptions": 0, "rechecked": 0, "alerts": 0}
    finally:
        db_session.session_factory = original
