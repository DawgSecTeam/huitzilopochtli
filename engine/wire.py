"""Shared wire-protocol helpers for /enroll, /join, and /checkin."""
from typing import Optional

from common.version import AGENT_VERSION

SQLITE_INT64_MIN = -(2 ** 63)
SQLITE_INT64_MAX = 2 ** 63 - 1


def is_valid_sqlite_int(
    value,
    *,
    min_value: int = 0,
    max_value: int = SQLITE_INT64_MAX,
) -> bool:
    """Return True if value is a non-bool int within [min_value, max_value]."""
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return min_value <= value <= max_value


def agent_version_compatible(agent_version: str) -> bool:
    """Check that an agent's major version matches the engine's AGENT_VERSION."""
    if not isinstance(agent_version, str) or not agent_version:
        return False
    try:
        return agent_version.split(".")[0] == AGENT_VERSION.split(".")[0]
    except Exception:
        return False


class WireError(Exception):
    """Base error for rejected wire requests (/enroll, /join, /checkin)."""

    def __init__(
        self,
        status_code: int,
        message: str,
        extra: Optional[dict] = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.extra = dict(extra) if extra else {}
