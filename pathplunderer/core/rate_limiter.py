"""Rate limiting, 429/503 Retry-After parsing, and adaptive request pacing."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, List, Optional

from ..constants import (
    AUTOTHROTTLE_COOLDOWN,
    AUTOTHROTTLE_MIN,
    AUTOTHROTTLE_STEP,
    AUTOTHROTTLE_THRESH,
    AUTOTHROTTLE_WARMUP,
    AUTOTHROTTLE_WINDOW,
    DEFAULT_MAX_RETRY_AFTER,
)


def parse_retry_after(header_val: Optional[str], max_wait: float = DEFAULT_MAX_RETRY_AFTER) -> Optional[float]:
    """Parse HTTP Retry-After header (seconds or HTTP-date) capped at max_wait."""
    if not header_val:
        return None
    raw = header_val.strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        if secs < 0:
            return 0.0
        return min(secs, max_wait)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return min(max(delta, 0.0), max_wait)
    except Exception:
        return None


class RateLimiter:
    """Thread-safe global requests-per-second limiter with optional adaptive cooldown."""

    def __init__(
        self,
        rate: float = 0.0,
        stop_event: Optional[threading.Event] = None,
        pause_event: Optional[threading.Event] = None,
    ) -> None:
        self.base_rate: float = max(0.0, float(rate))
        self.rate: float = self.base_rate
        self._stop = stop_event
        self._pause = pause_event
        self._lock = threading.Lock()
        self._last = time.monotonic()
        self._cooldown_until: float = 0.0

    def set_cooldown(self, delay_seconds: float) -> None:
        """Pause outbound requests across threads for ``delay_seconds``."""
        if delay_seconds <= 0:
            return
        with self._lock:
            target = time.monotonic() + delay_seconds
            if target > self._cooldown_until:
                self._cooldown_until = target

    def scale_rate(self, factor: float, min_rate: float = 1.0) -> None:
        """Temporarily adjust request rate (never exceeding base_rate when base_rate > 0)."""
        with self._lock:
            if self.rate <= 0:
                # If unlimited, apply a gentle fallback cap when backing off
                if factor < 1.0:
                    self.rate = max(min_rate, 10.0 * factor)
                return
            new_rate = max(min_rate, self.rate * factor)
            if self.base_rate > 0:
                new_rate = min(new_rate, self.base_rate)
            self.rate = new_rate

    def recover_rate(self) -> None:
        """Gradually recover rate back toward base_rate (or unlimited if base_rate == 0)."""
        with self._lock:
            if self.base_rate == 0.0:
                if self.rate > 0:
                    if self.rate >= 50.0:
                        self.rate = 0.0
                    else:
                        self.rate = self.rate * 1.25
                return
            if self.rate < self.base_rate:
                self.rate = min(self.base_rate, self.rate * 1.15)

    def acquire(self, cancel_event: Optional[threading.Event] = None) -> bool:
        """Block until the next request slot is available. Returns False if aborted."""
        while True:
            if self._stop is not None and self._stop.is_set():
                return False
            if cancel_event is not None and cancel_event.is_set():
                return False
            if self._pause is not None and not self._pause.is_set():
                self._pause.wait(0.05)
                continue

            wait = 0.0
            with self._lock:
                now = time.monotonic()
                if now < self._cooldown_until:
                    wait = self._cooldown_until - now
                elif self.rate > 0:
                    interval = 1.0 / self.rate
                    next_allowed = self._last + interval
                    if next_allowed > now:
                        wait = next_allowed - now
                    else:
                        self._last = now
                        return True
                else:
                    return True
            if wait > 0:
                time.sleep(min(wait, 0.05))


class AdaptiveRequestController:
    """Coordinates auto-throttling, 429/503 backoff, timeout backoff, and gradual recovery."""

    def __init__(
        self,
        *,
        max_threads: int,
        rate_limiter: RateLimiter,
        auto_throttle: bool = False,
        max_retry_after: float = DEFAULT_MAX_RETRY_AFTER,
        on_log: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.max_threads = max(1, int(max_threads))
        self.current_threads = self.max_threads
        self.rate_limiter = rate_limiter
        self.auto_throttle = auto_throttle
        self.max_retry_after = max_retry_after
        self.on_log = on_log

        self._lock = threading.Lock()
        self._req_window: List[bool] = []
        self._req_completed: int = 0
        self._consecutive_timeouts: int = 0
        self._consecutive_successes: int = 0
        self._last_throttle_time: float = 0.0
        self.throttled: bool = False
        self.timeout_count: int = 0
        self.rate_limit_hits: int = 0

    def record_success(self, status_code: int) -> None:
        """Update controller state after receiving an HTTP response."""
        with self._lock:
            self._req_completed += 1
            if status_code in (429, 503):
                self.rate_limit_hits += 1
                self._consecutive_successes = 0
            else:
                self._consecutive_timeouts = 0
                self._consecutive_successes += 1
                if self._consecutive_successes >= 25:
                    self._consecutive_successes = 0
                    self.rate_limiter.recover_rate()
                    if self.throttled and self.current_threads < self.max_threads:
                        self.current_threads = min(self.max_threads, self.current_threads + 1)

            if self.auto_throttle:
                self._evaluate_window_locked(is_error=(status_code in (429, 503)))

    def handle_retry_after(self, status_code: int, retry_after_header: Optional[str]) -> float:
        """Compute wait time for 429/503 responses and apply rate reduction."""
        parsed = parse_retry_after(retry_after_header, max_wait=self.max_retry_after)
        wait_secs = parsed if parsed is not None else (2.0 if status_code == 429 else 1.5)
        self.rate_limiter.scale_rate(0.5, min_rate=1.0)
        if wait_secs > 0:
            self.rate_limiter.set_cooldown(wait_secs)
        return wait_secs

    def record_timeout(self) -> None:
        """Record a timeout and apply exponential backoff when timeouts repeat."""
        with self._lock:
            self.timeout_count += 1
            self._consecutive_timeouts += 1
            self._consecutive_successes = 0
            self._req_completed += 1
            if self._consecutive_timeouts >= 3:
                backoff = min(5.0, 0.5 * (2 ** min(self._consecutive_timeouts - 3, 3)))
                self.rate_limiter.scale_rate(0.6, min_rate=1.0)
                self.rate_limiter.set_cooldown(backoff)
            if self.auto_throttle:
                self._evaluate_window_locked(is_error=True)

    def record_error(self) -> None:
        """Record a non-timeout connection/protocol error."""
        with self._lock:
            self._req_completed += 1
            self._consecutive_successes = 0
            if self.auto_throttle:
                self._evaluate_window_locked(is_error=True)

    def _evaluate_window_locked(self, is_error: bool) -> None:
        if self._req_completed < AUTOTHROTTLE_WARMUP:
            return
        self._req_window.append(is_error)
        if len(self._req_window) > AUTOTHROTTLE_WINDOW:
            self._req_window.pop(0)
        if len(self._req_window) < AUTOTHROTTLE_WINDOW:
            return
        err_rate = sum(self._req_window) / len(self._req_window)
        if err_rate < AUTOTHROTTLE_THRESH:
            return
        now = time.monotonic()
        if now - self._last_throttle_time < AUTOTHROTTLE_COOLDOWN:
            return
        if self.current_threads <= AUTOTHROTTLE_MIN:
            return
        new_t = max(AUTOTHROTTLE_MIN, int(self.current_threads * AUTOTHROTTLE_STEP))
        self.current_threads = new_t
        self._last_throttle_time = now
        self.throttled = True
        self._req_window.clear()
        if self.on_log:
            self.on_log(f"  [AUTO-THROTTLE] {err_rate*100:.0f}% errors → threads → {new_t}")
