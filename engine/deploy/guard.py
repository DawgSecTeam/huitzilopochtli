#!/usr/bin/env python3
"""Deploy pre-flight report (not a gate).

Reads /health on stdin and says what is live before the code underneath it is
swapped. It used to refuse a deploy while any competition was live, because
that swap killed the process mid-request — cutting a portal call in the air
could orphan a clone while End-time cleanup was still pending.

A reload is now a drain: SIGTERM stops the sweep loop, closes the event streams,
and waits for the work still in the air — the request being served, and the
portal call a finished request left running (a claim from the join page answers
the browser first) — before it lets go of the port (engine/server.py). Everything
a live competition needs survives in SQLite and on the portal — scores, run
clocks, pool pins, claims, and the durable release queue the next sweep picks up.
A stop destroys nothing, so nothing here stops an operator from deploying over a
live field.

The one case that still costs something is a *drain-unaware* engine — an older
build being restarted by this newer procedure. That is reported, not refused.
"""
import json
import sys


def live_count(payload) -> int:
    try:
        data = json.loads(payload) if isinstance(payload, str) else payload
        value = int((data or {}).get("live", 0))
    except (ValueError, TypeError, AttributeError):
        return 0
    return max(0, value)


def live_names(payload) -> list:
    try:
        data = json.loads(payload) if isinstance(payload, str) else payload
        rows = (data or {}).get("live_competitions") or []
        names = [r.get("name") or r.get("slug") for r in rows if isinstance(r, dict)]
        return [str(n) for n in names if n]
    except (ValueError, TypeError, AttributeError):
        return []


def drain_aware(payload) -> bool:
    """Whether the running engine drains on stop (absent key = older build)."""
    try:
        data = json.loads(payload) if isinstance(payload, str) else payload
        return bool((data or {}).get("graceful_stop", False))
    except (ValueError, TypeError, AttributeError):
        return False


def _describe(names: list) -> str:
    if not names:
        return ""
    shown = ", ".join(names[:5])
    more = f" (+{len(names) - 5} more)" if len(names) > 5 else ""
    return f" ({shown}{more})"


def main(argv=None) -> int:
    raw = sys.stdin.read() if not (argv and len(argv) > 1) else argv[1]
    live = live_count(raw)
    if not live:
        return 0
    names = _describe(live_names(raw))
    if not drain_aware(raw):
        sys.stderr.write(
            f"WARNING: {live} live competition(s) are running{names} and the "
            "engine serving them predates graceful reload: this restart will "
            "cut whatever it is mid-way through (a box check-in, a portal "
            "claim). The work is retried from the database and the portal, but "
            "if you can, finish the round first or upgrade once, then deploy "
            "over live runs freely.\n")
        return 0
    sys.stderr.write(
        f"note: {live} live competition(s) are running{names}; the restart "
        "drains in-flight requests and leaves their pools, clocks and scores "
        "alone.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
