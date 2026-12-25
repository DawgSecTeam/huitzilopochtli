"""P2 #21: request-error log amplification is capped.

socketserver's default handle_error prints a full traceback per failed
request; an unauthenticated flood therefore inflates stderr/the journal by
several KB per request. _EngineHTTPServer.handle_error now logs one truncated
line per distinct error through _ErrorLogCap (deduplicated, rate-limited) and
counts every error in metrics; client disconnects are counted but not logged.
"""
import sys
import time

from engine.http_support import _EngineHTTPServer, _ErrorLogCap
from engine.metrics import DEFAULT_METRICS


def _bare_server():
    """An _EngineHTTPServer without binding a socket, for handle_error calls."""
    srv = object.__new__(_EngineHTTPServer)
    srv._error_log_cap = _ErrorLogCap()
    return srv


def _handle(srv, exc, peer=("10.0.0.9", 1234)):
    """Call handle_error the way socketserver does: from inside the except
    block, where sys.exc_info() still describes the failure."""
    try:
        raise exc
    except Exception:
        srv.handle_error(None, peer)


def test_cap_deduplicates_within_a_window():
    cap = _ErrorLogCap()
    now = time.monotonic()
    assert cap.allow("k1", now) is True
    assert cap.allow("k1", now + 1) is False
    assert cap.allow("k1", now + 2) is False


def test_cap_limits_distinct_lines_per_window():
    cap = _ErrorLogCap()
    now = time.monotonic()
    logged = sum(cap.allow(f"key-{i}", now) for i in range(200))
    assert logged == _ErrorLogCap.MAX_PER_WINDOW


def test_cap_resets_each_window_and_reports_suppression(capsys):
    cap = _ErrorLogCap()
    now = time.monotonic()
    for i in range(100):
        cap.allow(f"key-{i}", now)
    assert cap.allow("key-0", now + _ErrorLogCap.WINDOW_S + 1) is True
    err = capsys.readouterr().err
    assert "suppressed" in err


def test_handle_error_logs_one_truncated_line(capsys):
    srv = _bare_server()
    _handle(srv, ValueError("x" * 500))
    out = capsys.readouterr().err
    assert out.count("\n") == 1
    assert "ValueError" in out
    assert "x" * 201 not in out  # message truncated to 200 chars
    assert "Traceback" not in out


def test_handle_error_suppresses_repeats(capsys):
    srv = _bare_server()
    for _ in range(10):
        _handle(srv, ValueError("same"))
    out = capsys.readouterr().err
    assert out.count("request error") == 1


def test_client_disconnects_are_counted_but_not_logged(capsys):
    srv = _bare_server()
    before = DEFAULT_METRICS.snapshot()["http"]["request_errors"]
    for exc in (BrokenPipeError(), ConnectionResetError(), ConnectionAbortedError()):
        _handle(srv, exc)
    assert capsys.readouterr().err == ""
    after = DEFAULT_METRICS.snapshot()["http"]["request_errors"]
    assert after - before == 3


def test_real_errors_increment_the_metrics_counter(capsys):
    srv = _bare_server()
    before = DEFAULT_METRICS.snapshot()["http"]["request_errors"]
    _handle(srv, RuntimeError("boom"))
    after = DEFAULT_METRICS.snapshot()["http"]["request_errors"]
    assert after - before == 1
