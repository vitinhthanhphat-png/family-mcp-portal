# SPDX-License-Identifier: AGPL-3.0-or-later
"""Background asyncio scheduler for Parental Control reconciliation, reports & retention pruning."""

from __future__ import annotations

import asyncio
import logging
import time

from app.parental.service import ParentalService
from app.security import redact_secrets

logger = logging.getLogger("family_mcp.parental.scheduler")


class ParentalScheduler:
    """Runs periodic reconciliation (30s), idempotent daily reports, and 6-hour retention pruning."""

    def __init__(self, service: ParentalService, *, tick_seconds: int = 30) -> None:
        self.service = service
        self.tick_seconds = max(5, int(tick_seconds))
        self._task: asyncio.Task[None] | None = None
        self._running = False
        self._last_prune_mono = 0.0

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self.service.store.prune_old_records(self.service.settings.parental_retention_days)
        self._last_prune_mono = time.monotonic()
        self._task = asyncio.create_task(self._loop(), name="fmp-parental-scheduler")

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        while self._running:
            try:
                await asyncio.wait_for(
                    self.service.reconcile_all(tick_seconds=self.tick_seconds),
                    timeout=25.0,
                )
            except asyncio.CancelledError:
                raise
            except asyncio.TimeoutError:
                logger.warning("Parental scheduler reconcile_all timed out after 25s")
            except Exception as exc:
                logger.warning("Parental scheduler reconcile_all failed: %s", redact_secrets(str(exc))[:160])

            try:
                await self.service.send_daily_report_if_due()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Parental scheduler daily report failed: %s", redact_secrets(str(exc))[:160])

            try:
                now_mono = time.monotonic()
                if (now_mono - self._last_prune_mono) >= 6 * 3600:
                    self.service.store.prune_old_records(self.service.settings.parental_retention_days)
                    self._last_prune_mono = now_mono
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Parental scheduler prune failed: %s", redact_secrets(str(exc))[:160])

            await asyncio.sleep(self.tick_seconds)
