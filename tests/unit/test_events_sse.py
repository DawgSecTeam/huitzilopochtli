"""Tests for the SSE EventBus and /api/events live score notification stream."""
import json
import queue
import threading
import urllib.request
import urllib.error

import pytest

from engine.events import EventBus
from engine.server import EngineContext, Handler, _EngineHTTPServer
from engine.store import Store


def test_event_bus_publishes_and_filters_by_competition():
    bus = EventBus()
    with bus.subscribe(competition_id="c1") as s1, \
            bus.subscribe(competition_id="c2") as s2, \
            bus.subscribe() as s_all:
        bus.notify_score("c1", reason="checkin", box_id="b1")
        assert s1.get(timeout=1.0) == ("score", {"reason": "checkin", "box_id": "b1", "competition_id": "c1"})
        assert s_all.get(timeout=1.0) == ("score", {"reason": "checkin", "box_id": "b1", "competition_id": "c1"})
        try:
            s2.get(timeout=0.05)
            assert False, "c2 subscriber should not receive c1 event"
        except queue.Empty:
            pass


def test_event_bus_close_wakes_subscribers():
    bus = EventBus()
    with bus.subscribe() as sub:
        bus.close()
        assert sub.get(timeout=1.0) is None


def test_sse_endpoint_streams_score_events(tmp_path):
    store = Store(str(tmp_path / "sse.db"))
    bus = EventBus()
    ctx = EngineContext(store=store, event_bus=bus)
    server = _EngineHTTPServer(("127.0.0.1", 0), Handler, ctx=ctx)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/events?comp=c1")
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            # Initial connected comment
            first = resp.readline().decode("utf-8")
            assert first.startswith(": connected")
            assert resp.readline() == b"\n"

            # Publish a score event for c1
            bus.notify_score("c1", reason="checkin", box_id="box-42")
            ev_line = resp.readline().decode("utf-8").strip()
            data_line = resp.readline().decode("utf-8").strip()
            assert ev_line == "event: score"
            assert data_line.startswith("data: ")
            payload = json.loads(data_line[len("data: "):])
            assert payload == {"competition_id": "c1", "reason": "checkin", "box_id": "box-42"}
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2)


@pytest.fixture
def active_event_stream(tmp_path):
    store = Store(str(tmp_path / "sse.db"))
    ctx = EngineContext(store=store, event_bus=EventBus())
    server = _EngineHTTPServer(("127.0.0.1", 0), Handler, ctx=ctx, max_conns=2)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urllib.request.urlopen(base + "/api/events", timeout=2) as stream:
            assert stream.readline().startswith(b": connected")
            yield base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_extra_event_stream_is_rejected(active_event_stream):
    with pytest.raises(urllib.error.HTTPError) as closed:
        urllib.request.urlopen(active_event_stream + "/api/events", timeout=2)
    with closed.value as response:
        assert response.code == 503


def test_event_stream_leaves_room_for_regular_requests(active_event_stream):
    with urllib.request.urlopen(active_event_stream + "/health", timeout=2) as health:
        assert json.load(health)["ok"]
