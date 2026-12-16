"""Bounded worker pool so long audits do not occupy polling handlers."""
from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable


class AuditQueue:
    def __init__(self, workers: int = 4) -> None:
        self.workers = max(1, workers)
        self._queue: asyncio.Queue[tuple[Callable[[], Awaitable[Any]], asyncio.Future]] | None = None
        self._tasks: list[asyncio.Task] = []

    async def start(self) -> None:
        if self._queue is not None:
            return
        self._queue = asyncio.Queue()
        self._tasks = [
            asyncio.create_task(self._worker()) for _ in range(self.workers)
        ]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        self._tasks = []
        self._queue = None

    async def _worker(self) -> None:
        assert self._queue is not None
        while True:
            factory, future = await self._queue.get()
            try:
                if not future.done():
                    future.set_result(await factory())
            except asyncio.CancelledError:
                if not future.done():
                    future.cancel()
                raise
            except Exception as exc:
                if not future.done():
                    future.set_exception(exc)
            finally:
                self._queue.task_done()

    async def submit(self, factory: Callable[[], Awaitable[Any]]) -> Any:
        if self._queue is None:
            return await factory()
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        await self._queue.put((factory, future))
        return await future
