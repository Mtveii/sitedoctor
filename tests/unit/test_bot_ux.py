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
