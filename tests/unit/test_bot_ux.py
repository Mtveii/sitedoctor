import pytest

from app.bot import handlers


class FakeMessage:
    def __init__(self) -> None:
        self.calls = []

    async def answer(self, text, **kwargs):
        self.calls.append({"text": text, "kwargs": kwargs})


@pytest.mark.asyncio
async def test_long_report_chunks_are_marked():
    message = FakeMessage()
    text = "\n".join(f"line {index}: " + "x" * 100 for index in range(200))

    await handlers._send_html_chunks(message, text, reply_markup="menu")

    assert len(message.calls) > 1
    assert "Часть 1/" in message.calls[0]["text"]
    assert f"Часть {len(message.calls)}/{len(message.calls)}" in message.calls[-1]["text"]
    assert message.calls[-1]["kwargs"].get("reply_markup") is not None


def test_report_language_switch():
    handlers._user_language[42] = "en"
    result = {"scores": {"overall_score": 80, "coverage_percent": 90, "scores": {}}}

    text = handlers._format_summary_report("https://example.com", result, user_id=42)

    assert "Overall score" in text
    assert "SiteDoctor — report" in text
    handlers._user_language.pop(42, None)


def test_report_verbosity_modes():
    result = {
        "scores": {"overall_score": 80, "coverage_percent": 90, "scores": {}},
        "performance": {},
        "quality": {"content_signals": {"signals": []}},
        "a11y": {
            "mode": "static-only",
            "confidence": "low",
            "static": {"findings": [{"selector": "img", "issue": "no alt"}]},
        },
        "environment": {"banners": {"server": {"product": "nginx"}}},
    }

    short = handlers._format_summary_report("https://example.com", result, user_id=11)
    assert "🧩" in short
    assert "Анимации" not in short
    assert "Окружение" not in short
    assert "Доступность" not in short

    detailed = handlers._format_summary_report(
        "https://example.com", result, user_id=11, mode="detailed"
    )
    assert "Анимации" in detailed
    assert "Окружение" in detailed
    assert "Доступность" in detailed

    minimal = handlers._format_summary_report(
        "https://example.com", result, user_id=11, mode="none"
    )
    assert "Производительность" not in minimal
    assert "/format detailed" in minimal


def test_report_explains_http_error_separately_from_tls():
    result = {
        "http": {"status_code": 503, "https_available": True},
        "scores": {"coverage_percent": 0, "scores": {}},
    }

    text = handlers._format_summary_report("https://example.com", result, user_id=7)

    assert "HTTP 503" in text
    assert "HTTPS доступен" in text
    assert "HTTPS не удалось подтвердить" not in text


def test_report_discloses_scoring_methodology():
    result = {
        "scores": {
            "overall_score": 50,
            "coverage_percent": 40,
            "disclaimer": "Weighted average of measured sections only.",
            "disclaimer_ru": "Взвешенное среднее только по измеренным разделам.",
            "scores": {},
        }
    }

    handlers._user_language[7] = "en"
    text = handlers._format_summary_report("https://example.com", result, user_id=7)
    assert "Weighted average of measured sections only." in text

    handlers._user_language[7] = "ru"
    ru_text = handlers._format_summary_report("https://example.com", result, user_id=7)
    assert "Взвешенное среднее" in ru_text
    handlers._user_language.pop(7, None)
