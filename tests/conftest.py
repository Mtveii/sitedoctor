import httpx
import pytest
from aiogram import Dispatcher

from app.bot.handlers import router

dp = Dispatcher()
dp.include_router(router)


@pytest.fixture
def html_response():
    def factory(url: str, body: str = "", status_code: int = 200) -> httpx.Response:
        return httpx.Response(
            status_code,
            headers={"content-type": "text/html; charset=utf-8"},
            content=body,
            request=httpx.Request("GET", url),
        )

    return factory
