from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import AppConfig
from app.database.models import Base

engine = None
session_factory = None

async def init_database(config: AppConfig):
    global engine, session_factory
    engine = create_async_engine(config.database.url, echo=config.database.echo, future=True)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

async def get_session():
    if session_factory is None:
        raise RuntimeError("Database not initialized")
    async with session_factory() as session:
        yield session
