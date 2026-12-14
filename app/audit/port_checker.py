"""Optional, tightly scoped reachability checks for standard web ports."""
from __future__ import annotations

import asyncio

from app.core.security import SecurityValidator

STANDARD_PORTS = (80, 443, 8080, 8443)


async def check_reachability(
    host: str,
    ports: tuple[int, ...] = STANDARD_PORTS,
    timeout: float = 0.5,
    delay: float = 0.1,
) -> dict[str, object]:
    """Probe only standard web ports when the operator explicitly opted in."""
    if SecurityValidator.is_blocked_host(host) or SecurityValidator.is_private_ip(host):
        return {
            "opt_in": True,
            "allowed": False,
            "error": "host не разрешён для проверки портов",
            "ports": {},
        }

    results: dict[str, str] = {}
    for port in ports:
        if port not in STANDARD_PORTS:
            continue
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            results[str(port)] = "open"
        except (OSError, TimeoutError):
            results[str(port)] = "closed_or_filtered"
        await asyncio.sleep(delay)

    return {
        "opt_in": True,
        "allowed": True,
        "ports": results,
        "note": "только стандартные веб-порты; сканирование сервисов не выполняется",
    }
