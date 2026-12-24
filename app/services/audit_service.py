"""Persistence service for audits, history, and comparisons."""
from datetime import UTC, datetime
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy import desc, select

from app.audit.drift import extract_config_fields, value_hash
from app.core.schema import get_schema_version
from app.database import session as db_session
from app.database.models import Audit, AuditSection, ConfigFieldHistory, User


class AuditService:
    @staticmethod
    async def save_audit(
        telegram_id: int,
        url: str,
        result: Dict[str, Any],
        username: Optional[str] = None,
    ) -> Optional[int]:
        if db_session.session_factory is None:
            return None

        scores_data = result.get("scores", {}) or {}
        section_scores = scores_data.get("scores", {}) or {}
        overall_score = scores_data.get("overall_score")
        coverage = float(scores_data.get("coverage_percent") or 0.0)
        parsed = urlparse(url)
        snapshot = dict(result)
        snapshot.setdefault("schema_version", 0)
        now = datetime.now(UTC).replace(tzinfo=None)

        async with db_session.session_factory() as session:
            user_stmt = select(User).where(User.telegram_id == telegram_id)
            user = (await session.execute(user_stmt)).scalar_one_or_none()
            if user is None:
                user = User(telegram_id=telegram_id, username=username)
                session.add(user)
                await session.flush()
            elif username and user.username != username:
                user.username = username

            audit = Audit(
                user_id=user.id,
                normalized_url=url,
                root_domain=parsed.hostname,
                status="completed",
                overall_score=overall_score if isinstance(overall_score, (int, float)) else None,
                coverage=coverage,
                started_at=now,
                completed_at=now,
                configuration_snapshot=snapshot,
            )
            session.add(audit)
            await session.flush()

            domain = parsed.hostname or ""
            for field_name, value in extract_config_fields(result).items():
                digest = value_hash(value)
                stmt = select(ConfigFieldHistory).where(
                    ConfigFieldHistory.telegram_id == telegram_id,
                    ConfigFieldHistory.domain == domain,
                    ConfigFieldHistory.field_name == field_name,
                )
                row = (await session.execute(stmt)).scalar_one_or_none()
                if row is None:
                    session.add(ConfigFieldHistory(
                        telegram_id=telegram_id,
                        domain=domain,
                        field_name=field_name,
                        value_hash=digest,
                        value_preview=value[:200],
                        first_seen_at=now,
                        last_seen_at=now,
                        last_changed_at=now,
                    ))
                else:
                    if row.value_hash != digest:
                        row.value_hash = digest
                        row.value_preview = value[:200]
                        row.last_changed_at = now
                    row.last_seen_at = now

            for section_name, score in section_scores.items():
                session.add(
                    AuditSection(
                        audit_id=audit.id,
                        section_name=section_name,
                        score=float(score) if isinstance(score, (int, float)) else None,
                        status="completed" if isinstance(score, (int, float)) else "insufficient_data",
                        metrics=result.get(section_name) if isinstance(result.get(section_name), dict) else None,
                    )
                )

            await session.commit()
            return audit.id

    @staticmethod
    async def get_latest_for_user(telegram_id: int) -> Optional[Dict[str, Any]]:
        if db_session.session_factory is None:
            return None

        async with db_session.session_factory() as session:
            stmt = (
                select(Audit)
                .join(User, Audit.user_id == User.id)
                .where(User.telegram_id == telegram_id)
                .order_by(desc(Audit.id))
                .limit(1)
            )
            audit = (await session.execute(stmt)).scalar_one_or_none()
            if audit is None:
                return None
            return {
                "id": audit.id,
                "url": audit.normalized_url,
                "overall_score": audit.overall_score,
                "coverage": audit.coverage,
                "completed_at": audit.completed_at,
                "result": audit.configuration_snapshot or {},
                "schema_version": get_schema_version(audit.configuration_snapshot or {}),
            }

    @staticmethod
    async def get_history_for_user(
        telegram_id: int, limit: int = 10, offset: int = 0
    ) -> list[dict[str, Any]]:
        if db_session.session_factory is None:
            return []

        async with db_session.session_factory() as session:
            stmt = (
                select(Audit)
                .join(User, Audit.user_id == User.id)
                .where(User.telegram_id == telegram_id)
                .order_by(desc(Audit.id))
                .offset(offset)
                .limit(limit)
            )
            audits = (await session.execute(stmt)).scalars().all()
            return [
                {
                    "id": a.id,
                    "url": a.normalized_url,
                    "overall_score": a.overall_score,
                    "coverage": a.coverage,
                    "completed_at": a.completed_at,
                }
                for a in audits
            ]

    @staticmethod
    async def get_last_two_for_compare(
        telegram_id: int,
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Return (previous, latest) audits for comparison, preferring same URL if available."""
        if db_session.session_factory is None:
            return None

        async with db_session.session_factory() as session:
            stmt = (
                select(Audit)
                .join(User, Audit.user_id == User.id)
                .where(User.telegram_id == telegram_id)
                .order_by(desc(Audit.id))
                .limit(20)
            )
            audits = (await session.execute(stmt)).scalars().all()
            if len(audits) < 2:
                return None

            latest = audits[0]
            same_url_prev = next(
                (a for a in audits[1:] if a.normalized_url == latest.normalized_url),
                None,
            )
            previous = same_url_prev or audits[1]

            def to_dict(a: Audit) -> Dict[str, Any]:
                return {
                    "id": a.id,
                    "url": a.normalized_url,
                    "overall_score": a.overall_score,
                    "coverage": a.coverage,
                    "completed_at": a.completed_at,
                    "result": a.configuration_snapshot or {},
                    "schema_version": get_schema_version(a.configuration_snapshot or {}),
                }

            return to_dict(previous), to_dict(latest)

    @staticmethod
    async def get_audits_for_url(
        telegram_id: int, url: str, limit: int = 2
    ) -> list[dict[str, Any]]:
        if db_session.session_factory is None:
            return []
        async with db_session.session_factory() as session:
            stmt = (
                select(Audit)
                .join(User, Audit.user_id == User.id)
                .where(
                    User.telegram_id == telegram_id,
                    Audit.normalized_url == url,
                )
                .order_by(desc(Audit.id))
                .limit(limit)
            )
            audits = (await session.execute(stmt)).scalars().all()
            return [
                {
                    "id": audit.id,
                    "url": audit.normalized_url,
                    "completed_at": audit.completed_at,
                    "result": audit.configuration_snapshot or {},
                }
                for audit in audits
            ]

    @staticmethod
    async def get_config_history(
        telegram_id: int, domain: str
    ) -> dict[str, datetime]:
        if db_session.session_factory is None:
            return {}
        async with db_session.session_factory() as session:
            stmt = select(ConfigFieldHistory).where(
                ConfigFieldHistory.telegram_id == telegram_id,
                ConfigFieldHistory.domain == domain,
            )
            rows = (await session.execute(stmt)).scalars().all()
            return {row.field_name: row.last_changed_at for row in rows}
