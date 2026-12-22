import pytest
from aiogram import Bot, Dispatcher
from aiogram.types import Chat, Message, Update, User

from app.bot.handlers import router
from app.bot.keyboards import AUDIT_KEYBOARD, MAIN_MENU

LEGACY_BUTTONS = ("📥 PDF", "📈 Тарифы")
COMMANDS = (
    "/start", "/audit", "/report", "/history", "/compare",
    "/drift", "/pdf", "/export md", "/lang ru", "/format short",
    "/help", "/cancel",
)


class FakeSession:
    def __init__(self) -> None:
        self.calls: list[object] = []

    async def close(self) -> None:
        return None

    async def __call__(self, bot, method, timeout=None):
        self.calls.append(method)
        return {
            "ok": True,
            "result": {
                "message_id": 1,
                "date": 1,
                "chat": {"id": 1, "type": "private"},
            },
        }


dp = Dispatcher()
dp.include_router(router)


def button_texts(keyboard):
    return [button.text for row in keyboard.keyboard for button in row]


@pytest.mark.asyncio
async def test_all_keyboard_buttons_and_commands_produce_a_response():
    bot = Bot(token="123:TEST")
    session = FakeSession()
    bot.session = session

    texts = [
        *button_texts(MAIN_MENU),
        *button_texts(AUDIT_KEYBOARD),
        *LEGACY_BUTTONS,
        *COMMANDS,
    ]
    try:
        for text in texts:
            session.calls.clear()
            update = Update(
                update_id=1,
                message=Message(
                    message_id=1,
                    date=1,
                    chat=Chat(id=1, type="private"),
                    from_user=User(id=1, is_bot=False, first_name="Tester"),
                    text=text,
                ),
            )
            await dp.feed_update(bot, update)
            assert session.calls, f"Кнопка или команда не дала ответа: {text}"
            assert "Не распознал команду" not in str(
                getattr(session.calls[0], "text", "")
            ), f"Не найден обработчик для: {text}"
    finally:
        await bot.session.close()


@pytest.mark.asyncio
async def test_audit_keyboard_buttons_work_with_saved_report(monkeypatch):
    from pathlib import Path

    from app.bot import handlers
    from app.services.audit_service import AuditService

    async def fake_latest(user_id):
        return {
            "url": "https://example.com",
            "result": {
                "url": "https://example.com",
                "http": {"status_code": 200, "https_available": True},
                "scores": {"overall_score": 80, "coverage_percent": 90, "scores": {}},
            },
        }

    monkeypatch.setattr(AuditService, "get_latest_for_user", fake_latest)
    monkeypatch.setattr(
        handlers,
        "build_pdf",
        lambda result, path, fixes: Path(path).write_bytes(b"%PDF-1.4") or True,
    )
    repeat_calls: list[str] = []

    async def fake_run(message, url):
        repeat_calls.append(url)

    monkeypatch.setattr(handlers, "_run_and_send_audit", fake_run)

    bot = Bot(token="123:TEST")
    session = FakeSession()
    bot.session = session

    try:
        for text in ("🔄 Повторить аудит", "📊 Подробный отчёт", "📥 PDF", "📥 Скачать отчёт", "🏠 Меню"):
            session.calls.clear()
            update = Update(
                update_id=1,
                message=Message(
                    message_id=1,
                    date=1,
                    chat=Chat(id=1, type="private"),
                    from_user=User(id=1, is_bot=False, first_name="Tester"),
                    text=text,
                ),
            )
            await dp.feed_update(bot, update)
            if text == "🔄 Повторить аудит":
                assert repeat_calls == ["https://example.com"]
                continue
            assert session.calls, f"Нет ответа на кнопку: {text}"
            assert "Нет сохранённого отчёта" not in str(
                getattr(session.calls[0], "text", "")
            ), f"Кнопка не нашла отчёт: {text}"
    finally:
        await session.close()
