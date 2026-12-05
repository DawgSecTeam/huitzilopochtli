"""Data model shared by agent and engine. See architecture.md §6, §14.

Pure stdlib dataclasses. No Pydantic (breaks the pure-Python/zipapp constraint).
All schema objects are serialized as JSON; on-box parsing is stdlib json only.
"""
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib.parse import urlsplit

from common.matchers import validate_matcher

SCHEMA_VERSION = 1

SLA_HISTORY_MAX = 10
_MAX_RAW_DEPTH = 16
#: SQLite INTEGER is signed 64-bit: a larger seq must be rejected as malformed,
#: not OverflowError at bind (a 500).
_MAX_WIRE_INT = 2 ** 63 - 1


def _require_str(d: dict, key: str) -> str:
    val = d.get(key)
    if not isinstance(val, str):
        raise ValueError(f"{key} must be a string")
    return val


def _require_int(d: dict, key: str) -> int:
    val = d.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{key} must be an integer")
    if not 0 <= val <= _MAX_WIRE_INT:
        raise ValueError(f"{key} out of range")
    return val


def _require_finite(d: dict, key: str, default: float = 0.0) -> float:
    val = d.get(key, default)
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise ValueError(f"{key} must be a finite number")
    return float(val)


def _nesting_exceeds(obj, limit: int) -> bool:
    stack = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            if depth > limit:
                return True
            children = node.values() if isinstance(node, dict) else node
            stack.extend((c, depth + 1) for c in children)
    return False


class Mode(str, Enum):
    HONOR = "honor"
    RANKED = "ranked"


class Category(str, Enum):
    VULN = "vuln"
    PENALTY = "penalty"
    PROHIBITED = "prohibited"


class CollectorStatus(str, Enum):
    OK = "ok"
    ERROR = "error"
    TIMEOUT = "timeout"
    # Never collected: scores 0, neither solved nor failed. Compatible both
    # ways — old agents never send it, requires-less checks never produce it.
    UNAVAILABLE = "unavailable"


# --- §6.1 CheckSpec (in Manifest — safe to ship to box) ---------------------

@dataclass
class CheckSpec:
    id: str
    type: str
    category: Category
    host_id: str
    collect_params: dict
    display_title: str
    display_max_points: int
    timeout_s: float = 5.0
    is_sla: bool = False
    # Collector checks these (PATH names / abs paths) BEFORE running; missing
    # yields UNAVAILABLE evidence — never a scripted "assume hardened" pass.
    requires: list = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "CheckSpec":
        return cls(
            id=d["id"],
            type=d["type"],
            category=Category(d["category"]),
            host_id=d["host_id"],
            collect_params=d.get("collect_params", {}),
            display_title=d["display_title"],
            display_max_points=d["display_max_points"],
            timeout_s=d.get("timeout_s", 5.0),
            is_sla=d.get("is_sla", False),
            requires=d.get("requires") or [],
        )


# --- §6.2 Evidence (collector output — no verdict, no points) --------------

@dataclass
class Evidence:
    check_id: str
    check_type: str
    host_id: str
    status: CollectorStatus
    raw: dict
    reason: str
    collected_monotonic: float
    collected_wall_claim: float  # DIAGNOSTIC ONLY, never a scoring input

    @classmethod
    def from_dict(cls, d: dict) -> "Evidence":
        if not isinstance(d, dict):
            raise ValueError("each evidence item must be an object")
        _require_str(d, "check_id")
        _require_str(d, "check_type")
        _require_str(d, "host_id")
        raw = d.get("raw", {})
        if not isinstance(raw, dict):
            raise ValueError("evidence.raw must be an object")
        if _nesting_exceeds(raw, _MAX_RAW_DEPTH):
            raise ValueError(
                f"evidence.raw nests deeper than {_MAX_RAW_DEPTH} levels"
            )
        reason = d.get("reason", "")
        if not isinstance(reason, str):
            raise ValueError("evidence.reason must be a string")
        _require_finite(d, "collected_monotonic", 0.0)
        _require_finite(d, "collected_wall_claim", 0.0)
        return cls(
            check_id=d["check_id"],
            check_type=d["check_type"],
            host_id=d["host_id"],
            status=CollectorStatus(d["status"]),
            raw=raw,
            reason=reason,
            collected_monotonic=d.get("collected_monotonic", 0.0),
            collected_wall_claim=d.get("collected_wall_claim", 0.0),
        )


# --- §6.3 RubricEntry (engine-only in ranked; on-box in honor) -------------

@dataclass
class SlaParams:
    interval_s: int
    points_per_interval: int
    hysteresis_fail_n: int = 2
    hysteresis_ok_n: int = 2
    max_intervals_per_checkin: int = 3

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> Optional["SlaParams"]:
        if d is None:
            return None
        return cls(
            interval_s=d["interval_s"],
            points_per_interval=d["points_per_interval"],
            hysteresis_fail_n=d.get("hysteresis_fail_n", 2),
            hysteresis_ok_n=d.get("hysteresis_ok_n", 2),
            max_intervals_per_checkin=d.get("max_intervals_per_checkin", 3),
        )


@dataclass
class RubricEntry:
    check_id: str
    category: Category
    matcher: dict
    points: int  # SIGNED; negative for penalty/prohibited
    sla: Optional[SlaParams] = None
    # Engine-side real wording; the ranked manifest ships generic titles.
    display_title: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "RubricEntry":
        return cls(
            check_id=d["check_id"],
            category=Category(d["category"]),
            matcher=d.get("matcher", {}),
            points=d["points"],
            sla=SlaParams.from_dict(d.get("sla")),
            display_title=str(d.get("display_title", "")),
        )


def scoring_component(matcher: dict, sla) -> str:
    if sla is not None:
        return "services"
    if isinstance(matcher, dict):
        tag = matcher.get("tag")
        if tag == "answer_equals" or (tag is None and "answer_equals" in matcher):
            return "forensics"
    return "hardening"


# --- §6.4 Manifest (signed, shipped to box) ---------------------------------

@dataclass
class ForensicsQuestion:
    """A scored forensics question as shipped in the Manifest.

    Question text and max points are public (rendered on-box); the answer key
    lives only in the RubricEntry matcher, never here.
    """
    id: str
    question: str
    max_points: int


@dataclass
class ServiceSpec:
    """Public service metadata (no expected values). Ranked competition UI
    uses this to label service rows; scoring stays in the rubric/SLA ledger."""
    id: str
    check_id: str
    display: str
    type: str
    interval_s: int
    points_per_interval: int


@dataclass
class Manifest:
    schema_version: int
    scenario_name: str
    scenario_version: int
    mode: Mode
    engine_url: Optional[str]
    hosts: list
    checks: list  # list[CheckSpec]
    theme: Optional[dict] = None
    # Scored forensics questions (question text only — no answer keys).
    forensics: Optional[list] = None  # list[ForensicsQuestion]
    services: Optional[list] = None  # list[ServiceSpec]

    @classmethod
    def from_dict(cls, d: dict) -> "Manifest":
        return cls(
            schema_version=d["schema_version"],
            scenario_name=d["scenario_name"],
            scenario_version=d["scenario_version"],
            mode=Mode(d["mode"]),
            engine_url=d.get("engine_url"),
            hosts=d.get("hosts", []),
            checks=[CheckSpec.from_dict(c) for c in d.get("checks", [])],
            theme=d.get("theme"),
            forensics=[
                ForensicsQuestion(
                    id=f["id"], question=f["question"], max_points=f["max_points"]
                )
                for f in d.get("forensics") or []
            ] or None,
            services=d.get("services") or None,
        )


# --- §6.5 Rubric -------------------------------------------------------------

@dataclass
class Rubric:
    schema_version: int
    scenario_name: str
    scenario_version: int
    entries: list  # list[RubricEntry]
    # Adversary schedule + seed live in the ENGINE's scenario record only (§12),
    # never in the manifest, never on a ranked box.

    @classmethod
    def from_dict(cls, d: dict) -> "Rubric":
        return cls(
            schema_version=d.get("schema_version", SCHEMA_VERSION),
            scenario_name=d.get("scenario_name", ""),
            scenario_version=d.get("scenario_version", 0),
            entries=[RubricEntry.from_dict(e) for e in d.get("entries", [])],
        )


# --- §6.6 Scoring result types (evaluator output) ---------------------------

@dataclass
class CheckResult:
    check_id: str
    category: Category
    awarded_points: int
    passed: bool
    reason: str
    # Engine fills the real wording only for results the box may see
    # (passed / incurred penalties); "" otherwise.
    title: str = ""


@dataclass
class SlaStatus:
    check_id: str
    state: str  # "UP" | "DOWN"
    accrued_points: int
    history: list = field(default_factory=list)  # list[str]


@dataclass
class ScoreBreakdown:
    scenario_name: str
    scenario_version: int
    total: int
    results: list  # list[CheckResult]; on the box wire, passed/incurred only
    sla_status: list  # list[SlaStatus] — empty in honor mode
    computed_at: float
    # Ranked-only aggregate forensics award so the box can split the total
    # without per-question results (§11.4); None from pre-split engines.
    forensics_points: Optional[int] = None


# --- §9.4 Bundle (collector output assembled for transmission/evaluation) --

@dataclass
class Bundle:
    box_id: str
    seq: int
    boot_id: str
    agent_version: str
    scenario_name: str
    scenario_version: int
    evidence: list  # list[Evidence]
    created_wall_claim: float  # DIAGNOSTIC ONLY
    # §14.3: stamped on every bundle; the engine rejects incompatible values.
    schema_version: int = SCHEMA_VERSION

    @classmethod
    def from_dict(cls, d: dict) -> "Bundle":
        if not isinstance(d, dict):
            raise ValueError("bundle must be an object")
        _require_str(d, "box_id")
        _require_int(d, "seq")
        _require_str(d, "boot_id")
        _require_str(d, "agent_version")
        _require_str(d, "scenario_name")
        _require_int(d, "scenario_version")
        _require_finite(d, "created_wall_claim", 0.0)
        if not isinstance(d.get("evidence"), list):
            raise ValueError("evidence must be a list")
        evidence = [Evidence.from_dict(ev) for ev in d.get("evidence", [])]
        schema_version = d.get("schema_version", SCHEMA_VERSION)
        if isinstance(schema_version, bool) or not isinstance(schema_version, int):
            raise ValueError("schema_version must be an integer")
        return cls(
            box_id=d["box_id"],
            seq=d["seq"],
            boot_id=d["boot_id"],
            agent_version=d["agent_version"],
            scenario_name=d["scenario_name"],
            scenario_version=d["scenario_version"],
            evidence=evidence,
            created_wall_claim=d.get("created_wall_claim", 0.0),
            schema_version=schema_version,
        )


# --- §12 / §14.2 Directive + protocol response envelopes -------------------

@dataclass
class Directive:
    event_id: str
    action: str
    params: dict


@dataclass
class CheckinResponse:
    server_time: float
    score: ScoreBreakdown
    directives: list  # list[Directive]
    next_checkin_s: int
    last_seq: int
    # Every directive ever issued (§12.1), re-sent each check-in
    # (at-least-once); the agent dedups by event_id.
    issued_directives: list = field(default_factory=list)  # list[Directive]
    run_status: str = "running"  # running|finished|disqualified|ended
    run_ends_at: Optional[float] = None
    player_name: Optional[str] = None
    competition_name: Optional[str] = None
    rank: Optional[int] = None
    rank_total: Optional[int] = None
    # §7.1: a disqualified run keeps playing its full clock — this flag only
    # tells the box; scores stay excluded from the leaderboard.
    disqualified: bool = False


@dataclass
class EnrollResponse:
    ok: bool
    box_id: str
    checkin_interval_s: int


# --- §6.7 Validation ---------------------------------------------------------

_REQUIRED_CHECK_SPEC_KEYS = (
    "id", "type", "category", "host_id", "collect_params",
    "display_title", "display_max_points",
)
_REQUIRED_MANIFEST_KEYS = (
    "schema_version", "scenario_name", "scenario_version", "mode", "hosts", "checks",
)
_REQUIRED_RUBRIC_ENTRY_KEYS = ("check_id", "category", "matcher", "points")
_REQUIRED_RUBRIC_KEYS = (
    "schema_version", "scenario_name", "scenario_version", "entries",
)
_ACCENT_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_WIN_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/])")


def is_path_requires_entry(entry: str) -> bool:
    """True when a ``requires`` entry names an absolute filesystem path (POSIX or Windows)."""
    return entry.startswith("/") or bool(_WIN_ABS_PATH_RE.match(entry))


def is_valid_requires_entry(entry) -> bool:
    """True for a bare command name or an absolute POSIX/Windows path (no relative paths)."""
    if not isinstance(entry, str) or not entry.strip() or entry != entry.strip():
        return False
    if is_path_requires_entry(entry):
        return True
    return "/" not in entry and "\\" not in entry and ":" not in entry


def validate_manifest(obj: dict) -> list:
    """Return a list of human-readable error strings; empty list = valid. Both
    the authoring toolchain and the agent call this on the parsed dict; no
    silent coercion."""
    errors = []
    if not isinstance(obj, dict):
        return ["manifest must be a JSON object"]

    for key in _REQUIRED_MANIFEST_KEYS:
        if key not in obj:
            errors.append(f"manifest missing required key '{key}'")

    if "schema_version" in obj:
        version = obj["schema_version"]
        if isinstance(version, bool) or not isinstance(version, int):
            errors.append("manifest schema_version must be an integer")
        elif version != SCHEMA_VERSION:
            errors.append(
                f"manifest schema_version {version!r} != "
                f"supported {SCHEMA_VERSION!r}"
            )

    scenario_name = obj.get("scenario_name")
    if scenario_name is not None and (
        not isinstance(scenario_name, str) or not scenario_name.strip()
    ):
        errors.append("manifest.scenario_name must be a non-empty string")
    scenario_version = obj.get("scenario_version")
    if scenario_version is not None and (
        isinstance(scenario_version, bool)
        or not isinstance(scenario_version, int)
        or scenario_version < 0
    ):
        errors.append("manifest.scenario_version must be a non-negative integer")

    if "mode" in obj and obj["mode"] not in (Mode.HONOR.value, Mode.RANKED.value):
        errors.append(f"manifest mode must be 'honor' or 'ranked', got {obj['mode']!r}")

    engine_url = obj.get("engine_url")
    if engine_url is not None:
        if not isinstance(engine_url, str) or not engine_url.strip():
            errors.append("manifest.engine_url must be a non-empty string")
        else:
            parts = urlsplit(engine_url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                errors.append(
                    f"manifest.engine_url must be an http(s) URL with a host, "
                    f"got {engine_url!r}"
                )
    if obj.get("mode") == Mode.RANKED.value and not engine_url:
        errors.append("manifest mode is 'ranked' but engine_url is missing/empty")

    hosts = obj.get("hosts")
    if hosts is not None:
        if not isinstance(hosts, list):
            errors.append("manifest.hosts must be a list")
        elif not all(isinstance(h, str) and h.strip() for h in hosts):
            errors.append("manifest.hosts entries must be non-empty strings")

    checks = obj.get("checks")
    if checks is None:
        pass  # already reported as missing above
    elif not isinstance(checks, list):
        errors.append("manifest.checks must be a list")
    else:
        seen_ids = set()
        for idx, check in enumerate(checks):
            ref = f"manifest.checks[{idx}]"
            if not isinstance(check, dict):
                errors.append(f"{ref} must be an object")
                continue
            for key in _REQUIRED_CHECK_SPEC_KEYS:
                if key not in check:
                    errors.append(f"{ref} missing required key '{key}'")
            cid = check.get("id")
            if cid is not None:
                if not isinstance(cid, str) or not cid.strip():
                    errors.append(f"{ref}.id must be a non-empty string")
                elif cid in seen_ids:
                    errors.append(f"{ref} duplicate check id '{cid}'")
                else:
                    seen_ids.add(cid)
            check_type = check.get("type")
            if check_type is not None and (
                not isinstance(check_type, str) or not check_type.strip()
            ):
                errors.append(f"{ref}.type must be a non-empty string")
            host_id = check.get("host_id")
            if host_id is not None and (
                not isinstance(host_id, str) or not host_id.strip()
            ):
                errors.append(f"{ref}.host_id must be a non-empty string")
            display_title = check.get("display_title")
            if display_title is not None and not isinstance(display_title, str):
                errors.append(f"{ref}.display_title must be a string")
            max_points = check.get("display_max_points")
            if max_points is not None and (
                isinstance(max_points, bool) or not isinstance(max_points, int)
                or max_points < 0
            ):
                errors.append(f"{ref}.display_max_points must be a non-negative integer")
            timeout_s = check.get("timeout_s")
            if timeout_s is not None and (
                isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float))
                or not math.isfinite(timeout_s) or timeout_s <= 0
            ):
                errors.append(f"{ref}.timeout_s must be a finite positive number")
            is_sla = check.get("is_sla")
            if is_sla is not None and not isinstance(is_sla, bool):
                errors.append(f"{ref}.is_sla must be a boolean")
            requires = check.get("requires")
            if requires is not None:
                if not isinstance(requires, list):
                    errors.append(f"{ref}.requires must be a list")
                elif not all(is_valid_requires_entry(r) for r in requires):
                    errors.append(
                        f"{ref}.requires entries must be non-empty bare command "
                        "names or absolute paths"
                    )
            if "category" in check and check["category"] not in (
                Category.VULN.value, Category.PENALTY.value, Category.PROHIBITED.value
            ):
                errors.append(
                    f"{ref}.category must be one of vuln/penalty/prohibited, "
                    f"got {check['category']!r}"
                )
            # §6.1: collect_params must never contain rubric data.
            collect_params = check.get("collect_params")
            if collect_params is not None and not isinstance(collect_params, dict):
                errors.append(f"{ref}.collect_params must be an object")
            elif isinstance(collect_params, dict):
                for leaked_key in ("expect", "points", "matcher"):
                    if leaked_key in collect_params:
                        errors.append(
                            f"{ref}.collect_params must not contain '{leaked_key}' "
                            "(rubric data must never ship in the manifest)"
                        )

    services = obj.get("services")
    if services is not None:
        if not isinstance(services, list):
            errors.append("manifest.services must be a list")
        else:
            seen_service_ids = set()
            for idx, svc in enumerate(services):
                ref = f"manifest.services[{idx}]"
                if not isinstance(svc, dict):
                    errors.append(f"{ref} must be an object")
                    continue
                for key in ("id", "check_id", "display", "type",
                            "interval_s", "points_per_interval"):
                    if key not in svc:
                        errors.append(f"{ref} missing required key '{key}'")
                sid = svc.get("id")
                if isinstance(sid, str) and sid:
                    if sid in seen_service_ids:
                        errors.append(f"{ref} duplicate service id '{sid}'")
                    seen_service_ids.add(sid)
                elif sid is not None:
                    errors.append(f"{ref}.id must be a non-empty string")
                if svc.get("check_id") is not None and (
                        not isinstance(svc["check_id"], str) or not svc["check_id"]):
                    errors.append(f"{ref}.check_id must be a non-empty string")
                if svc.get("display") is not None and (
                        not isinstance(svc["display"], str) or not svc["display"]):
                    errors.append(f"{ref}.display must be a non-empty string")
                if svc.get("type") is not None and (
                        not isinstance(svc["type"], str) or not svc["type"]):
                    errors.append(f"{ref}.type must be a non-empty string")
                for key in ("interval_s", "points_per_interval"):
                    val = svc.get(key)
                    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                        errors.append(f"{ref}.{key} must be a positive integer")

    forensics = obj.get("forensics")
    if forensics is not None:
        if not isinstance(forensics, list):
            errors.append("manifest.forensics must be a list")
        else:
            seen_fq_ids = set()
            # Each forensics question compiles into its own forensics_answer
            # CheckSpec with the same id — collision against author-written
            # checks only, by design.
            check_ids = {
                c.get("id") for c in (checks or [])
                if isinstance(c, dict) and c.get("id") is not None
                and c.get("type") != "forensics_answer"
            }
            for idx, fq in enumerate(forensics):
                ref = f"manifest.forensics[{idx}]"
                if not isinstance(fq, dict):
                    errors.append(f"{ref} must be an object")
                    continue
                for key in ("id", "question", "max_points"):
                    if key not in fq:
                        errors.append(f"{ref} missing required key '{key}'")
                fid = fq.get("id")
                if fid is not None:
                    if not isinstance(fid, str) or not fid.strip():
                        errors.append(f"{ref}.id must be a non-empty string")
                    elif fid in seen_fq_ids:
                        errors.append(f"{ref} duplicate forensics id '{fid}'")
                    elif fid in check_ids:
                        errors.append(f"{ref} id '{fid}' collides with a check id")
                    seen_fq_ids.add(fid)
                question = fq.get("question")
                if question is not None and (
                    not isinstance(question, str) or not question.strip()
                ):
                    errors.append(f"{ref}.question must be a non-empty string")
                max_points = fq.get("max_points")
                if max_points is not None and (
                    isinstance(max_points, bool) or not isinstance(max_points, int)
                    or max_points <= 0
                ):
                    errors.append(f"{ref}.max_points must be a positive integer")
                # Leak guard: answer keys live only in the rubric.
                for leaked_key in ("answer", "answers"):
                    if leaked_key in fq:
                        errors.append(
                            f"{ref} must not contain '{leaked_key}' "
                            "(answer keys must never ship in the manifest)"
                        )

    theme = obj.get("theme")
    if theme is not None:
        if not isinstance(theme, dict):
            errors.append("manifest.theme must be an object or null")
        else:
            for key in ("title", "organization", "accent", "logo_b64", "readme_text"):
                if key in theme and theme[key] is not None and not isinstance(theme[key], str):
                    errors.append(f"manifest.theme.{key} must be a string")
            accent = theme.get("accent")
            if isinstance(accent, str) and not _ACCENT_RE.match(accent):
                errors.append(
                    f"manifest.theme.accent must be a #rrggbb color, got {accent!r}"
                )

    return errors


def _matcher_errors(matcher, ref: str) -> list:
    """Validate a rubric entry's matcher would resolve at evaluation time.

    Delegates to common.matchers.validate_matcher — one validator, so the
    upload-time check and the runtime predicate cannot drift."""
    if not isinstance(matcher, dict):
        return []  # shape error already reported by the caller
    return [f"{ref}: {err}" for err in validate_matcher(matcher)]


def validate_rubric(obj: dict) -> list:
    """Return a list of human-readable error strings; empty list = valid."""
    errors = []
    if not isinstance(obj, dict):
        return ["rubric must be a JSON object"]

    for key in _REQUIRED_RUBRIC_KEYS:
        if key not in obj:
            errors.append(f"rubric missing required key '{key}'")

    if "schema_version" in obj:
        version = obj["schema_version"]
        if isinstance(version, bool) or not isinstance(version, int):
            errors.append("rubric schema_version must be an integer")
        elif version != SCHEMA_VERSION:
            errors.append(
                f"rubric schema_version {version!r} != "
                f"supported {SCHEMA_VERSION!r}"
            )

    scenario_name = obj.get("scenario_name")
    if scenario_name is not None and (
        not isinstance(scenario_name, str) or not scenario_name.strip()
    ):
        errors.append("rubric.scenario_name must be a non-empty string")
    scenario_version = obj.get("scenario_version")
    if scenario_version is not None and (
        isinstance(scenario_version, bool)
        or not isinstance(scenario_version, int)
        or scenario_version < 0
    ):
        errors.append("rubric.scenario_version must be a non-negative integer")

    entries = obj.get("entries")
    if entries is None:
        pass  # already reported as missing above
    elif not isinstance(entries, list):
        errors.append("rubric.entries must be a list")
    else:
        seen_ids = set()
        for idx, entry in enumerate(entries):
            ref = f"rubric.entries[{idx}]"
            if not isinstance(entry, dict):
                errors.append(f"{ref} must be an object")
                continue
            for key in _REQUIRED_RUBRIC_ENTRY_KEYS:
                if key not in entry:
                    errors.append(f"{ref} missing required key '{key}'")
            if "category" in entry and entry["category"] not in (
                Category.VULN.value, Category.PENALTY.value, Category.PROHIBITED.value
            ):
                errors.append(
                    f"{ref}.category must be one of vuln/penalty/prohibited, "
                    f"got {entry['category']!r}"
                )
            points = entry.get("points")
            if isinstance(points, bool) or not isinstance(points, int):
                errors.append(f"{ref}.points must be an integer")
            elif category := entry.get("category"):
                if category == Category.VULN.value and points < 0:
                    errors.append(f"{ref}: category 'vuln' must have points >= 0")
                if category in (Category.PENALTY.value, Category.PROHIBITED.value) and points > 0:
                    errors.append(
                        f"{ref}: category {category!r} must have points <= 0"
                    )
            if not isinstance(entry.get("matcher"), dict):
                errors.append(f"{ref}.matcher must be an object")
            else:
                errors.extend(_matcher_errors(entry["matcher"], ref))
            cid = entry.get("check_id")
            if cid is not None:
                if not isinstance(cid, str) or not cid.strip():
                    errors.append(f"{ref}.check_id must be a non-empty string")
                elif cid in seen_ids:
                    errors.append(f"{ref} duplicate check_id '{cid}'")
                else:
                    seen_ids.add(cid)
            sla = entry.get("sla")
            if sla is not None and not isinstance(sla, dict):
                errors.append(f"{ref}.sla must be an object or null")
            elif isinstance(sla, dict):
                interval_s = sla.get("interval_s")
                if (isinstance(interval_s, bool)
                        or not isinstance(interval_s, (int, float))
                        or not math.isfinite(interval_s)
                        or interval_s <= 0):
                    errors.append(
                        f"{ref}.sla.interval_s must be a finite positive number"
                    )
                ppi = sla.get("points_per_interval")
                if isinstance(ppi, bool) or not isinstance(ppi, int) or ppi <= 0:
                    errors.append(
                        f"{ref}.sla.points_per_interval must be a positive integer"
                    )
                for key in ("hysteresis_fail_n", "hysteresis_ok_n",
                            "max_intervals_per_checkin"):
                    if key in sla:
                        val = sla.get(key)
                        if (isinstance(val, bool) or not isinstance(val, int)
                                or val <= 0):
                            errors.append(
                                f"{ref}.sla.{key} must be a positive integer"
                            )
                unknown = sorted(set(sla) - set(SlaParams.__dataclass_fields__))
                if unknown:
                    errors.append(f"{ref}.sla has unknown key(s): {', '.join(unknown)}")

            # A zero-point non-SLA entry can never change the score and would
            # make the board count a "fixed" vuln awarding nothing. SLA
            # entries carry points=0 legitimately (points_per_interval pays).
            if (not isinstance(points, bool) and isinstance(points, int)
                    and not isinstance(sla, dict) and points == 0):
                errors.append(
                    f"{ref}.points must be non-zero for a non-SLA entry"
                )

    return errors
