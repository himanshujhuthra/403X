"""Async HTTP requester with retry, rate, delay, and backoff controls."""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from config import DEFAULT_RETRIES
from core.errors import diagnostic_from_exception
from core.logger import DebugLogger


@dataclass(slots=True)
class ResponseSnapshot:
    url: str
    method: str
    status_code: int
    headers: dict[str, str]
    text: str
    elapsed: float
    redirect_target: str | None


@dataclass(slots=True)
class RateController:
    rate: float = 0.0
    delay: float = 0.0
    safe: bool = False
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _last_request: float = 0.0
    throttle_multiplier: float = 1.0

    async def wait(self) -> None:
        base_delay = self.delay
        if self.safe and base_delay < 0.25:
            base_delay = 0.25

        jitter = random.uniform(0, min(0.35, base_delay + 0.05))
        requested_delay = (base_delay + jitter) * self.throttle_multiplier

        async with self._lock:
            if self.rate > 0:
                min_interval = 1.0 / self.rate
                elapsed = time.monotonic() - self._last_request
                requested_delay = max(requested_delay, min_interval - elapsed)
            if requested_delay > 0:
                await asyncio.sleep(requested_delay)
            self._last_request = time.monotonic()

    def slow_down(self) -> None:
        self.throttle_multiplier = min(self.throttle_multiplier * 1.7, 8.0)


class AsyncRequester:
    def __init__(
        self,
        *,
        timeout: float,
        proxy: str | None,
        concurrency: int,
        rate_controller: RateController,
        debug_logger: DebugLogger,
    ) -> None:
        self.timeout = timeout
        self.proxy = proxy
        self.rate_controller = rate_controller
        self.debug_logger = debug_logger
        self.semaphore = asyncio.Semaphore(max(1, concurrency))
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            verify=True,
            proxy=proxy,
            http2=True,
            headers={"User-Agent": "403X/1.0 SMART Access Control Scanner"},
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        content: str | bytes | None = None,
        retries: int = DEFAULT_RETRIES,
    ) -> ResponseSnapshot:
        headers = headers or {}
        async with self.semaphore:
            await self.rate_controller.wait()
            self.debug_logger.request(url=url, method=method, headers=headers, proxy=self.proxy)

            last_exc: Exception | None = None
            for attempt in range(retries + 1):
                try:
                    response = await self._client.request(method, url, headers=headers, content=content)
                    if response.status_code == 429:
                        self.rate_controller.slow_down()
                        if attempt < retries:
                            await asyncio.sleep(1.0 + attempt)
                            continue

                    snapshot = ResponseSnapshot(
                        url=str(response.url),
                        method=method,
                        status_code=response.status_code,
                        headers=dict(response.headers),
                        text=response.text,
                        elapsed=response.elapsed.total_seconds(),
                        redirect_target=response.headers.get("location"),
                    )
                    return snapshot
                except httpx.LocalProtocolError as exc:
                    self.debug_logger.error(diagnostic_from_exception(exc))
                    return ResponseSnapshot(
                        url=url, method=method, status_code=505,
                        headers={}, text="HTTP Version Not Supported by Transport",
                        elapsed=0.0, redirect_target=None
                    )
                except Exception as exc:  # noqa: BLE001 - transformed into structured diagnostics
                    last_exc = exc
                    if attempt < retries:
                        await asyncio.sleep(0.4 * (attempt + 1))
                        continue
                    diagnostic = diagnostic_from_exception(exc)
                    self.debug_logger.error(diagnostic)
                    raise

            if last_exc is not None:
                raise last_exc
            raise RuntimeError("request failed without an exception")

    async def __aenter__(self) -> "AsyncRequester":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

