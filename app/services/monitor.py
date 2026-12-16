"""Opt-in periodic rechecks with drift/failure alerts."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from app.audit.drift import diff_snapshots
from app.audit.orchestrator import AuditOrchestrator
from app.core.config import AppConfig
from app.core.metrics import increment, log_event
from app.database import session as db_session
from app.database.models import Subscription, User
from app.services.audit_service import AuditService


async def run_monitor_once(bot: Any, config: AppConfig) -> dict[str, int]:
    summary = {"subscriptions": 0, "rechecked": 0, "alerts": 0}
    if db_session.session_factory is None:
        return summary

    async with db_session.session_factory() as db:
        stmt = (
            select(Subscription, User)
            .join(User, Subscription.user_id == User.id)
            .where(Subscription.status == "active")
        )
        pairs = (await db.execute(stmt)).all()

    for subscription, user in pairs:
        summary["subscriptions"] += 1
        latest = await AuditService.get_latest_for_user(user.telegram_id)
        if not latest or not latest.get("completed_at"):
            continue
        completed_at = latest["completed_at"]
        if completed_at.tzinfo is None:
            completed_at = completed_at.replace(tzinfo=timezone.utc)
        age_hours = (
            datetime.now(timezone.utc) - completed_at
        ).total_seconds() / 3600
        if age_hours < config.audit.monitor_interval_hours:
            continue

        url = latest["url"]
        try:
            current = await AuditOrchestrator(config.audit).run(url, user.telegram_id)
        except Exception as exc:
            log_event("monitor_recheck_failed", user_id=user.telegram_id, error=str(exc))
            continue
        summary["rechecked"] += 1
        increment("monitor_rechecks")

        drift = diff_snapshots(latest.get("result") or {}, current)
        confirmed = (current.get("vulnerabilities") or {}).get("vulnerabilities") or []
        if not (drift["changes"] or drift["stale"] or confirmed):
            continue
        lines = ["🚨 SiteDoctor: изменения на сайте"]
        if drift["changes"]:
            lines.append(f"Изменений полей: {len(drift['changes'])}")
        if drift["stale"]:
            lines.append(f"Не менялись ≥{drift['stale_threshold_days']} дн.: {len(drift['stale'])}")
        if confirmed:
            lines.append(f"Подтверждённых проблем: {len(confirmed)}")
        lines.append(f"Сайт: {url}")
        await bot.send_message(chat_id=user.telegram_id, text="\n".join(lines))
        summary["alerts"] += 1
        increment("monitor_alerts")
    return summary


async def monitor_loop(bot: Any, config: AppConfig) -> None:
    interval = max(1, config.audit.monitor_interval_hours) * 3600
    while True:
        await asyncio.sleep(interval)
        try:
            await run_monitor_once(bot, config)
        except Exception as exc:
            log_event("monitor_loop_error", error=str(exc))
