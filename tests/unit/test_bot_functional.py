from datetime import datetime
from pathlib import Path

import pytest
import pytest_asyncio
from aiogram import Bot
from aiogram.types import Chat, Message, Update, User
from conftest import dp

from app.bot import handlers
from app.core.config import AppConfig, DatabaseConfig
from app.database import session as db_session
from app.services.audit_service import AuditService

pytestmark = pytest.mark.asyncio

USER_ID = 4242


class FakeSession:
    def __init__(self):
        self.calls = []

    async def __call__(self, bot, method, timeout=None):
        self.calls.append(method)
        return {
            "ok": True,
            "result": {
                "message_id": 1,
                "date": 1,
                "chat": {"id": USER_ID, "type": "private"},
            },
        }

    async def close(self):
        return None


def make_result(url: str, score: int = 80) -> dict:
    return {
        "schema_version": 1,
        "url": url,
        "http": {
            "status_code": 200,
            "final_url": url,
            "https_available": True,
            "certificate_valid": True,
            "certificate_days_remaining": 60,
            "response_time_ms": 123.4,
            "headers": {"server": "nginx", "strict-transport-security": "max-age=31536000"},
            "tls": {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                    "chain_length": 2, "chain_complete": True, "hostname_match": True},
            "redirect_analysis": {"hop_count": 0},
        },
        "seo": {
            "page_retrieved": True, "title": "Example", "title_length": 7,
            "meta_description": "A decent description", "meta_description_length": 20,
            "h1_count": 1, "language": "en", "canonical": url,
            "robots_txt_present": True, "sitemap_xml_present": False,
            "images_without_alt": 1,
        },
        "performance": {"performance_score": score, "score_source": "pagespeed",
                        "confidence": "high", "fcp": 400, "lcp": 1200, "ttfb_ms": 123.4},
        "mobile": {"page_retrieved": True},
        "technical": {"page_retrieved": True, "compression_present": True,
                      "cache_headers_present": False},
        "vulnerabilities": {
            "status": "warning",
            "vulnerabilities": [{"severity": "medium", "title": "Missing CSP",
                                 "evidence": "header not found"}],
            "findings": [{"severity": "low", "category": "optimization",
                          "title": "Оптимизация: скрипты без defer",
                          "evidence": "статический анализ"}],
            "warnings": ["Нет CSP"],
            "leaks": ["Server раскрывает технологию: nginx"],
        },
        "quality": {
            "design": {"score": 90, "findings": ["Поля формы без доступной подписи: 1."],
                       "animation": {"css_scan_complete": True, "declarations": 1,
                                     "keyframes": 0, "reduced_motion_found": True}},
            "optimization": {"score": 75, "findings": ["Скрипты без async/defer: 1."]},
            "content_signals": {"signals": [{"type": "ai_slop", "count": 1,
                                             "details": ["много общих фраз"]}]},
            "content_metrics": {"ai_slop": {"score": 30, "label": "medium"},
                                "disclaimer": "не детектор ИИ"},
            "data_leaks": {"scan_complete": True, "findings": []},
        },
        "a11y": {"mode": "static-only", "confidence": "low",
                 "static": {"findings": [{"selector": "img", "issue": "no alt"}]},
                 "mobile_static": {"findings": []}},
        "environment": {"banners": {"server": {"product": "nginx", "version": "1.24"}},
                        "stack": [], "debug_signals": [], "eol": []},
        "availability": {"status_code": 200, "ok": True, "reason": "нормальный ответ",
                         "usable_pages": 1},
        "scores": {
            "overall_score": score,
            "coverage_percent": 100,
            "confidence": "high",
            "unscored_sections": [],
            "scores": {"performance": score, "seo": 85, "mobile": 100,
                       "security": 70, "technical": 50, "design": 90,
                       "optimization": 75},
        },
        "configuration_snapshot": {"headers": {"server": "nginx"}},
    }


@pytest_asyncio.fixture
async def bot_harness(monkeypatch):
    await db_session.init_database(
        AppConfig(database=DatabaseConfig(url="sqlite+aiosqlite:///:memory:"))
    )
    monkeypatch.setattr(handlers, "_user_language", {USER_ID: "ru"})
    monkeypatch.setattr(handlers, "_user_report_mode", {USER_ID: "short"})
    monkeypatch.setattr(handlers, "_last_audit", {})
    monkeypatch.setattr(handlers, "_audit_counts", {})
    monkeypatch.setattr(handlers, "_active_tasks", {})
    monkeypatch.setattr(handlers, "_audit_cache", handlers.AuditCache(600))

    score_box = {"value": 80}

    class FakeOrchestrator:
        async def run(self, url, user_id, progress=None):
            if progress:
                await progress("🌐 Проверяю...")
            return make_result(url, score_box["value"])

    monkeypatch.setattr(handlers, "AuditOrchestrator", lambda: FakeOrchestrator())
    monkeypatch.setattr(
        handlers, "build_pdf",
        lambda result, path, fixes: Path(path).write_bytes(b"%PDF-1.4") or True,
    )

    bot = Bot(token="123:TEST")
    session = FakeSession()
    bot.session = session

    async def send(text: str):
        session.calls.clear()
        handlers._last_audit.clear()
        handlers._audit_counts.clear()
        update = Update(
            update_id=1,
            message=Message(
                message_id=1,
                date=datetime.now(),
                chat=Chat(id=USER_ID, type="private"),
                from_user=User(id=USER_ID, is_bot=False, first_name="Tester"),
                text=text,
            ),
        )
        await dp.feed_update(bot, update)
        return list(session.calls)

    try:
        yield send, score_box
    finally:
        await session.close()
        if db_session.engine is not None:
            await db_session.engine.dispose()
            db_session.engine = None
            db_session.session_factory = None


async def test_full_bot_functional_flow(bot_harness):
    send, score_box = bot_harness

    def text_of(calls):
        return " ".join(str(getattr(call, "text", "")) for call in calls)

    assert "SiteDoctor" in text_of(await send("/start"))
    assert "ссылку" in text_of(await send("🔍 Проверить сайт"))
    assert "Некорректный" in text_of(await send("https://127.0.0.1/"))

    calls = await send("https://example.com")
    assert "🩺" in text_of(calls)
    assert "example.com" in text_of(calls)

    assert "80.0/100" in text_of(await send("/report"))
    assert "📜" in text_of(await send("📜 История"))
    assert "/history 2" in text_of(await send("/history 1"))

    detailed = text_of(await send("📊 Подробный отчёт"))
    assert "HTTP и TLS" in detailed
    assert "Замечания безопасности" in detailed

    assert "Нет сохранённого отчёта" not in text_of(await send("📥 PDF"))
    assert "Нет сохранённого отчёта" not in text_of(await send("📥 Скачать отчёт"))
    def filenames(calls):
        return [
            str(getattr(getattr(c, "document", None), "filename", ""))
            for c in calls
        ]

    assert any(f.endswith(".pdf") for f in filenames(await send("/pdf")))
    assert any(f.endswith(".md") for f in filenames(await send("/export md")))
    assert any(f.endswith(".json") for f in filenames(await send("/export json")))

    assert "Главное меню" in text_of(await send("🏠 Меню"))
    assert "помощь" in text_of(await send("❓ Помощь")).lower()

    assert "Режим отчёта: detailed" in text_of(await send("/format detailed"))
    assert "Анимации" in text_of(await send("/report"))
    assert "Режим отчёта: short" in text_of(await send("/format short"))
    assert "Анимации" not in text_of(await send("/report"))
    assert "Режим отчёта: none" in text_of(await send("/format none"))
    assert "Производительность" not in text_of(await send("/report"))
    await send("/format short")

    assert "Язык отчёта: en" in text_of(await send("/lang en"))
    assert "Overall score" in text_of(await send("/report"))
    await send("/lang ru")

    score_box["value"] = 65
    calls = await send("🔄 Повторить аудит")
    assert "example.com" in text_of(calls)

    compare = text_of(await send("⚖️ Сравнить"))
    assert "Сравнение аудитов" in compare
    assert "→" in compare

    drift = text_of(await send("/drift https://example.com"))
    assert "Дрейф конфигурации" in drift

    assert "Активных операций нет" in text_of(await send("/cancel"))
    assert "Не распознал команду" in text_of(await send("привет"))


async def test_reports_and_exports_use_persisted_data(bot_harness):
    send, _ = bot_harness
    await send("https://example.com")

    latest = await AuditService.get_latest_for_user(USER_ID)
    assert latest is not None
    assert latest["url"] == "https://example.com/"

    history = await AuditService.get_history_for_user(USER_ID, limit=10)
    assert len(history) >= 1
