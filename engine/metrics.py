"""Lightweight in-process observability counters for the ranked engine.

Stdlib-only and thread-safe. Exposed via ``GET /admin/api/metrics`` so
operators can diagnose verify-gate saturation, check-in latency, rate limiting,
connection pressure, and SSE fan-out without attaching a profiler.
"""
import collections
import threading
import time
from typing import Optional

from common.crypto import signing


def _percentile(sorted_vals: list, pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return round(sorted_vals[idx], 2)


class EngineMetrics:
    """Thread-safe runtime counters and bounded latency rings."""

    _LATENCY_WINDOW = 200

    def __init__(self):
        self._lock = threading.Lock()
        self._started_monotonic = time.monotonic()
        self.verify_calls = 0
        self.verify_saturated = 0
        self.verify_in_flight = 0
        self._verify_ms: collections.deque = collections.deque(maxlen=self._LATENCY_WINDOW)
        self.checkins_ok = 0
        self.checkins_error = 0
        self._checkin_ms: collections.deque = collections.deque(maxlen=self._LATENCY_WINDOW)
        self.rate_limited = 0
        self.conn_shed_503 = 0
        self.request_errors = 0

    def record_verify_start(self) -> None:
        with self._lock:
            self.verify_calls += 1
            self.verify_in_flight += 1

    def record_verify_end(self, elapsed_ms: float) -> None:
        with self._lock:
            self.verify_in_flight = max(0, self.verify_in_flight - 1)
            self._verify_ms.append(elapsed_ms)

    def record_verify_saturated(self) -> None:
        with self._lock:
            self.verify_saturated += 1

    def record_checkin(self, ok: bool, elapsed_ms: float) -> None:
        with self._lock:
            if ok:
                self.checkins_ok += 1
            else:
                self.checkins_error += 1
            self._checkin_ms.append(elapsed_ms)

    def record_rate_limited(self) -> None:
        with self._lock:
            self.rate_limited += 1

    def record_conn_shed(self) -> None:
        with self._lock:
            self.conn_shed_503 += 1

    def record_request_error(self) -> None:
        with self._lock:
            self.request_errors += 1

    def snapshot(
        self,
        *,
        verify_limit: int = 0,
        requests_in_flight: int = 0,
        max_conns: int = 0,
        sse_subscribers: int = 0,
        live_competitions: Optional[int] = None,
    ) -> dict:
        with self._lock:
            v_samples = sorted(self._verify_ms)
            c_samples = sorted(self._checkin_ms)
            data = {
                "uptime_s": round(time.monotonic() - self._started_monotonic, 1),
                "crypto_backend": signing.backend_name(),
                "verify_gate": {
                    "limit": verify_limit,
                    "in_flight": self.verify_in_flight,
                    "calls": self.verify_calls,
                    "saturated_503": self.verify_saturated,
                    "avg_ms": round(sum(v_samples) / len(v_samples), 2) if v_samples else 0.0,
                    "p95_ms": _percentile(v_samples, 95.0),
                    "max_ms": round(v_samples[-1], 2) if v_samples else 0.0,
                },
                "checkins": {
                    "ok": self.checkins_ok,
                    "error": self.checkins_error,
                    "avg_ms": round(sum(c_samples) / len(c_samples), 2) if c_samples else 0.0,
                    "p95_ms": _percentile(c_samples, 95.0),
                    "max_ms": round(c_samples[-1], 2) if c_samples else 0.0,
                },
                "http": {
                    "requests_in_flight": requests_in_flight,
                    "max_conns": max_conns,
                    "conn_shed_503": self.conn_shed_503,
                    "rate_limited": self.rate_limited,
                    "request_errors": self.request_errors,
                    "sse_subscribers": sse_subscribers,
                },
            }
        if live_competitions is not None:
            data["live_competitions"] = live_competitions
        return data


DEFAULT_METRICS = EngineMetrics()
