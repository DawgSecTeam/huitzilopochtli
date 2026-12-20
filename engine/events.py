"""In-process publish/subscribe bus for Server-Sent Events (SSE).

Stdlib-only and thread-safe: check-in and admin handlers publish lightweight
notifications (e.g. score changes) without blocking on slow or disconnected
clients, and SSE handler threads stream them to connected browsers.
"""
import queue
import threading
from typing import Optional


class _Subscription:
    """One connected SSE client's bounded event queue."""

    def __init__(self, bus: "EventBus", competition_id: Optional[str] = None,
                 maxsize: int = 32):
        self._bus = bus
        self.competition_id = competition_id
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)

    def push(self, item) -> None:
        """Enqueue an event (or None sentinel), dropping oldest if full."""
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self._queue.put_nowait(item)
            except queue.Full:
                pass

    def get(self, timeout: float = 15.0):
        """Return the next (event_type, data) tuple, None on close, or raise queue.Empty."""
        return self._queue.get(timeout=timeout)

    def __enter__(self) -> "_Subscription":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._bus._unsubscribe(self)


class EventBus:
    """Thread-safe fan-out bus for live UI notifications."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subs: set[_Subscription] = set()
        self._closed = False

    def subscribe(self, competition_id: Optional[str] = None) -> _Subscription:
        sub = _Subscription(self, competition_id=competition_id)
        with self._lock:
            if self._closed:
                sub.push(None)
            else:
                self._subs.add(sub)
        return sub

    def _unsubscribe(self, sub: _Subscription) -> None:
        with self._lock:
            self._subs.discard(sub)

    def publish(self, event_type: str, data: dict, *,
                competition_id: Optional[str] = None) -> None:
        """Broadcast an event to all matching subscribers without blocking."""
        with self._lock:
            if self._closed:
                return
            targets = list(self._subs)
        item = (event_type, data)
        for sub in targets:
            if (sub.competition_id is None
                    or sub.competition_id == competition_id):
                # Orphan events are global broadcasts, not members of any one
                # competition; filtered subscribers must not receive them.
                sub.push(item)

    def notify_score(self, competition_id: Optional[str] = None, **extra) -> None:
        """Convenience helper for score/leaderboard change notifications."""
        payload = dict(extra)
        if competition_id is not None:
            payload["competition_id"] = competition_id
        self.publish("score", payload, competition_id=competition_id)

    def subscriber_count(self) -> int:
        """Number of currently connected SSE clients."""
        with self._lock:
            return len(self._subs)

    def close(self) -> None:
        """Wake all subscribers with a None sentinel so SSE handlers exit."""
        with self._lock:
            self._closed = True
            targets = list(self._subs)
            self._subs.clear()
        for sub in targets:
            sub.push(None)
