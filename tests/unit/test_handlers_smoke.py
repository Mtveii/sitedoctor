import pytest

from app.bot import handlers
from app.services.audit_service import AuditService


class FakeUser:
    id = 77
    username = "tester"


class FakeStatus:
    async def edit_text(self, text, **kwargs):
        return None


class FakeMessage:
    def __init__(self) -> None:
        self.from_user = FakeUser()
        self.answers = []

    async def answer(self, text, **kwargs):
        self.answers.append((text, kwargs))
        return FakeStatus()


class FakeOrchestrator:
    async def run(self, url, user_id, progress=None):
        return {
            "url": url,
            "scores": {"scores": {}, "overall_score": 80, "coverage_percent": 90},
        }


@pytest.mark.asyncio
async def test_basic_commands_respond():
    message = FakeMessage()

    await handlers.cmd_start(message)
    await handlers.cmd_help(message)
    await handlers.cmd_cancel(message)

    assert len(message.answers) == 3
    assert "SiteDoctor" in message.answers[0][0]


@pytest.mark.asyncio
async def test_legacy_pdf_button_responds(monkeypatch):
    async def no_latest(*args, **kwargs):
        return None

    monkeypatch.setattr(AuditService, "get_latest_for_user", no_latest)
    message = FakeMessage()

    await handlers.cmd_pdf(message)

    assert "Нет сохранённого отчёта" in message.answers[0][0]


@pytest.mark.asyncio
async def test_unknown_text_never_silently_ignored():
    message = FakeMessage()

    await handlers.unknown_text(message)

    assert "Не распознал" in message.answers[0][0]


@pytest.mark.asyncio
async def test_cooldown_prevents_second_audit(monkeypatch):
    handlers._last_audit.pop(FakeUser.id, None)
    monkeypatch.setattr(handlers, "AuditOrchestrator", lambda: FakeOrchestrator())

    async def no_save(*args, **kwargs):
        return None

    monkeypatch.setattr(AuditService, "save_audit", no_save)

    message = FakeMessage()
    await handlers._run_and_send_audit(message, "https://example.com")
    first_count = len(message.answers)
    await handlers._run_and_send_audit(message, "https://example.com")

    assert first_count > 0
    assert any("Подождите" in text for text, _ in message.answers[first_count:])
