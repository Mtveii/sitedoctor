#!/usr/bin/env python3
"""SiteDoctor bot entry point."""
import asyncio
import logging
import os

# Load .env file manually
script_dir = os.path.dirname(os.path.abspath(__file__))
env_path = os.path.join(script_dir, ".env")
if os.path.exists(env_path):
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                os.environ[key] = value

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.types import BotCommand

from app.bot.handlers import router, set_audit_queue
from app.core.config import AppConfig
from app.database.session import init_database
from app.services.audit_queue import AuditQueue
from app.services.monitor import monitor_loop

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def get_config() -> AppConfig:
    return AppConfig()

async def main():
    config = get_config()
    await init_database(config)
    bot = Bot(token=config.bot.token, default=DefaultBotProperties(parse_mode="HTML"))
    dp = Dispatcher()
    dp.include_router(router)
    queue = AuditQueue(config.audit.worker_count)
    if config.audit.worker_pool_enabled:
        await queue.start()
    set_audit_queue(queue)
    monitor_task = (
        asyncio.create_task(monitor_loop(bot, config))
        if config.audit.monitor_enabled
        else None
    )

    await bot.set_my_commands([
        BotCommand(command="start", description="Запуск и приветствие"),
        BotCommand(command="audit", description="Новый аудит"),
        BotCommand(command="report", description="Последний отчёт"),
        BotCommand(command="history", description="История"),
        BotCommand(command="compare", description="Сравнить два аудита"),
        BotCommand(command="drift", description="Дрейф конфигурации"),
        BotCommand(command="pdf", description="Скачать PDF"),
        BotCommand(command="export", description="Экспорт md/json"),
        BotCommand(command="lang", description="Язык отчёта ru/en"),
        BotCommand(command="format", description="Отчёт: detailed|short|none"),
        BotCommand(command="help", description="Помощь"),
        BotCommand(command="cancel", description="Отменить"),
    ])

    try:
        logger.info("Starting SiteDoctor bot...")
        await dp.start_polling(bot)
    finally:
        if monitor_task is not None:
            monitor_task.cancel()
        await queue.stop()
        await bot.session.close()

if __name__ == "__main__":
    asyncio.run(main())
