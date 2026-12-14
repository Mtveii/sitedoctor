"""Persistence service for audits, history, and comparisons."""
from datetime import datetime
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urlparse
from sqlalchemy import select, desc
from app.core.schema import get_schema_version
from app.database import session as db_session
from app.database.models import User, Audit, AuditSection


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
        now = datetime.utcnow()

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
    async def get_history_for_user(telegram_id: int, limit: int = 10) -> List[Dict[str, Any]]:
        if db_session.session_factory is None:
            return []

        async with db_session.session_factory() as session:
            stmt = (
                select(Audit)
                .join(User, Audit.user_id == User.id)
                .where(User.telegram_id == telegram_id)
                .order_by(desc(Audit.id))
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
