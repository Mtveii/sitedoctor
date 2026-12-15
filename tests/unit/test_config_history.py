from copy import deepcopy

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.database import session as db_session
from app.database.models import Base
from app.services.audit_service import AuditService


@pytest.mark.asyncio
async def test_config_history_is_saved_per_field(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(db_session, "session_factory", factory)

    snapshot = {
        "http": {
            "status_code": 200,
            "headers": {"server": "nginx/1.18.0"},
            "tls": {"protocol": "TLSv1.2"},
        }
    }
    await AuditService.save_audit(1, "https://example.com", snapshot)
    updated = deepcopy(snapshot)
    updated["http"]["headers"]["server"] = "nginx/1.24.0"
    await AuditService.save_audit(1, "https://example.com", updated)

    history = await AuditService.get_config_history(1, "example.com")
    audits = await AuditService.get_audits_for_url(
        1, "https://example.com", limit=2
    )

    assert "headers.server" in history
    assert "tls.protocol" in history
    assert len(audits) == 2
    await engine.dispose()
