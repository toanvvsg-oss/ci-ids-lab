"""Reliable async sensor telemetry delivery, health tracking, and heartbeats."""

from __future__ import annotations

import asyncio
import time
from contextlib import suppress
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import httpx


def _utc_now(epoch: float | None = None) -> str:
    if epoch is None:
        return datetime.now(timezone.utc).isoformat()
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


class DeliveryTracker:
    """Tracks delivery outcomes, retries, drops, and computed sensor health."""

    def __init__(
        self,
        sensor_name: str,
        stale_after_seconds: float = 30.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sensor_name = sensor_name
        self.stale_after_seconds = stale_after_seconds
        self.clock = clock
        self.reset_stats()

    def reset_stats(self) -> None:
        self._started_epoch: float = self.clock()
        self.sent: int = 0
        self.heartbeats_sent: int = 0
        self.retries: int = 0
        self.failures: int = 0
        self.dropped: int = 0
        self.consecutive_failures: int = 0
        self.last_success_ts: str | None = None
        self._last_success_epoch: float | None = None
        self.last_attempt_ts: str | None = None
        self.last_status_code: int | None = None
        self.last_error: str | None = None
        self._last_delivery_had_retries: bool = False
        self._last_drop_epoch: float | None = None

    def record_retry(
        self, status_code: int | None = None, error: str | None = None
    ) -> None:
        now = self.clock()
        self.retries += 1
        self.last_attempt_ts = _utc_now(now)
        self.last_status_code = status_code
        self.last_error = error

    def record_success(
        self,
        status_code: int = 200,
        *,
        had_retries: bool = False,
        is_heartbeat: bool = False,
    ) -> None:
        now = self.clock()
        if is_heartbeat:
            self.heartbeats_sent += 1
        else:
            self.sent += 1
        self.consecutive_failures = 0
        self._last_success_epoch = now
        self.last_success_ts = _utc_now(now)
        self.last_attempt_ts = self.last_success_ts
        self.last_status_code = status_code
        self.last_error = None
        self._last_delivery_had_retries = had_retries

    def record_failure(
        self, status_code: int | None = None, error: str | None = None
    ) -> None:
        now = self.clock()
        self.failures += 1
        self.consecutive_failures += 1
        self.last_attempt_ts = _utc_now(now)
        self.last_status_code = status_code
        self.last_error = error

    def record_drop(self) -> None:
        now = self.clock()
        self.dropped += 1
        self._last_drop_epoch = now
        self.last_error = "Delivery queue full; alert dropped"

    def compute_status(self, in_queue: int = 0) -> str:
        now = self.clock()
        if self.consecutive_failures >= 2:
            return "unhealthy"
        if self.dropped > 0 and (
            self._last_success_epoch is None
            or (
                self._last_drop_epoch is not None
                and self._last_drop_epoch >= self._last_success_epoch
            )
        ):
            return "unhealthy"
        if self.consecutive_failures >= 1:
            return "degraded"
        if self._last_success_epoch is not None:
            if (now - self._last_success_epoch) > self.stale_after_seconds:
                return "degraded"
            if self._last_delivery_had_retries:
                return "degraded"
            return "healthy"
        # No successful delivery yet: healthy during startup grace window, then degraded
        if (now - self._started_epoch) > self.stale_after_seconds:
            return "degraded"
        return "healthy"

    def snapshot(self, in_queue: int = 0) -> dict[str, Any]:
        return {
            "sensor_name": self.sensor_name,
            "status": self.compute_status(in_queue=in_queue),
            "sent": self.sent,
            "heartbeats_sent": self.heartbeats_sent,
            "retries": self.retries,
            "failures": self.failures,
            "consecutive_failures": self.consecutive_failures,
            "dropped": self.dropped,
            "last_success_ts": self.last_success_ts,
            "last_attempt_ts": self.last_attempt_ts,
            "last_status_code": self.last_status_code,
            "last_error": self.last_error,
            "in_queue": in_queue,
        }


class AsyncAlertShipper:
    """Bounded-queue async HTTP alert shipper with retries, backoff, and heartbeats."""

    def __init__(
        self,
        sensor_name: str,
        console_url: str,
        sensor_token: str = "",
        *,
        max_queue: int = 200,
        max_retries: int = 3,
        backoff_delays: tuple[float, ...] = (0.15, 0.3, 0.6),
        timeout_seconds: float = 3.0,
        heartbeat_interval_seconds: float = 10.0,
        stale_after_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
        client_factory: Callable[[], Any] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sensor_name = sensor_name
        self.console_url = console_url.rstrip("/")
        self.sensor_token = sensor_token
        self.max_queue = max_queue
        self.max_retries = max_retries
        self.backoff_delays = backoff_delays
        self.timeout_seconds = timeout_seconds
        self.heartbeat_interval_seconds = heartbeat_interval_seconds
        self.transport = transport
        self.client_factory = client_factory
        self.sleep_fn = sleep_fn
        self.clock = clock

        self.tracker = DeliveryTracker(
            sensor_name=sensor_name,
            stale_after_seconds=stale_after_seconds,
            clock=clock,
        )
        self._queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(
            maxsize=max_queue
        )
        self._worker_task: asyncio.Task[None] | None = None
        self._heartbeat_task: asyncio.Task[None] | None = None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.sensor_token:
            headers["X-Sensor-Token"] = self.sensor_token
        return headers

    def _build_client(self) -> Any:
        if self.client_factory is not None:
            return self.client_factory()
        kwargs: dict[str, Any] = {"timeout": self.timeout_seconds}
        if self.transport is not None:
            kwargs["transport"] = self.transport
        return httpx.AsyncClient(**kwargs)

    def enqueue(self, url: str, payload: dict[str, Any]) -> bool:
        """Queue an alert for background delivery; drops if queue is full."""
        try:
            self._queue.put_nowait((url, payload))
            return True
        except asyncio.QueueFull:
            self.tracker.record_drop()
            return False

    async def deliver_now(
        self,
        url: str,
        payload: dict[str, Any],
        *,
        is_heartbeat: bool = False,
        max_retries_override: int | None = None,
    ) -> bool:
        """Deliver a single JSON payload with bounded retries and status checking."""
        retries_allowed = (
            self.max_retries if max_retries_override is None else max_retries_override
        )
        headers = self._headers()

        for attempt in range(retries_allowed + 1):
            status_code: int | None = None
            error_msg: str | None = None
            try:
                async with self._build_client() as client:
                    resp = await client.post(url, json=payload, headers=headers)
                status_code = resp.status_code
                if 200 <= status_code < 300:
                    self.tracker.record_success(
                        status_code=status_code,
                        had_retries=(attempt > 0),
                        is_heartbeat=is_heartbeat,
                    )
                    return True
                error_msg = f"HTTP {status_code}"
            except Exception as exc:
                error_msg = f"{type(exc).__name__}: {exc}"

            if attempt < retries_allowed:
                self.tracker.record_retry(status_code=status_code, error=error_msg)
                delay = (
                    self.backoff_delays[min(attempt, len(self.backoff_delays) - 1)]
                    if self.backoff_delays
                    else 0.0
                )
                if delay > 0:
                    await self.sleep_fn(delay)
            else:
                self.tracker.record_failure(status_code=status_code, error=error_msg)
                return False

        return False

    async def send_heartbeat(self) -> bool:
        """Send a periodic sensor heartbeat to ids-console."""
        url = f"{self.console_url}/api/sensors/heartbeat"
        payload = {
            "sensor": self.sensor_name,
            "sensor_name": self.sensor_name,
            "timestamp": _utc_now(self.clock()),
            "delivery": self.snapshot(),
        }
        return await self.deliver_now(
            url,
            payload,
            is_heartbeat=True,
            max_retries_override=min(1, self.max_retries),
        )

    async def _worker_loop(self) -> None:
        while True:
            url, payload = await self._queue.get()
            try:
                await self.deliver_now(url, payload)
            finally:
                self._queue.task_done()

    async def _heartbeat_loop(self) -> None:
        while True:
            await self.send_heartbeat()
            await self.sleep_fn(self.heartbeat_interval_seconds)

    def start(self) -> None:
        """Start background delivery worker and periodic heartbeat tasks."""
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(self._worker_loop())
        if self._heartbeat_task is None or self._heartbeat_task.done():
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    async def stop(self) -> None:
        """Stop background tasks cleanly."""
        for task in (self._worker_task, self._heartbeat_task):
            if task is not None and not task.done():
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
        self._worker_task = None
        self._heartbeat_task = None

    def snapshot(self) -> dict[str, Any]:
        return self.tracker.snapshot(in_queue=self._queue.qsize())

    def reset_stats(self) -> None:
        self.tracker.reset_stats()
