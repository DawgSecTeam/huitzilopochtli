#!/usr/bin/env python3
"""Report live competitions and drain support from /health before a restart."""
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
