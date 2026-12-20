"""Score-board derivation — one implementation shared by every renderer.

Pure, I/O-free; accepts dataclass or dict manifests. The honor board is
positive-only: failed checks are never identified, only counted — the
renderers cannot drift, and cannot leak an oracle either."""
from dataclasses import dataclass, field

from common.html_shell import ACCENT_RE
from common.matchers import normalize_answer
from common.schema import SLA_HISTORY_MAX

@dataclass
class FixedVuln:
    title: str
    points: int

@dataclass
class ActivePenalty:
    title: str
    points: int

@dataclass
class ForensicsEntry:
    id: str
    question: str
    max_points: int
    ordinal: int = 0                # answers-file ordinal (0 = unknown)
    answers_path: str = ""
    answered: bool = False          # results say this question earned its points
    points: int = 0                 # awarded on the last grade (0 when unanswered)
    submitted: bool = False         # non-blank answer collected, correct or not
    graded: bool = False            # a scoring result for it exists

@dataclass
class ServiceEntry:
    check_id: str
    title: str
    state: str                      # "UP" | "DOWN" | "" (pre-first-tick)
    accrued_points: int
    history: list = field(default_factory=list)  # list[str], oldest -> newest

@dataclass
class Board:
    title: str
    organization: str | None
    accent: str | None              # validated #rrggbb, else None
    total: int
    max_possible: int
    progress_pct: int               # 0-100
    has_hardening: bool = False
    fixed: list = field(default_factory=list)       # list[FixedVuln]
    vulns_fixed: int = 0
    vulns_total: int = 0
    remaining: int = 0
    all_fixed: bool = False
    penalties: list = field(default_factory=list)   # list[ActivePenalty]
    forensics: list = field(default_factory=list)   # list[ForensicsEntry]
    forensics_earned: int = 0
    forensics_submitted: int = 0    # questions with a non-blank answer collected
    services: list = field(default_factory=list)    # ranked only, from SlaStatus
    services_clean: int = 0
    hardening_points: int | None = None
    service_points: int | None = None
    forensics_points: int | None = None

def _manifest_checks(manifest) -> list:
    checks = getattr(manifest, "checks", None)
    if checks is None and isinstance(manifest, dict):
        checks = manifest.get("checks", [])
    return checks or []

def ranked_split(total, sla_status, forensics_points=None) -> tuple:
    """(hardening, forensics, service) split of a ranked total.

    The box re-derives the engine's own split from data it already carries;
    the three always sum to total (§11.4)."""
    service = 0
    for s in (sla_status or []):
        accrued = (s.accrued_points if hasattr(s, "accrued_points")
                   else (s or {}).get("accrued_points", 0))
        service += int(accrued or 0)
    forensics = max(0, int(forensics_points or 0))
    return int(total) - service - forensics, forensics, service

def _check_field(check, name, default=None):
    if isinstance(check, dict):
        return check.get(name, default)
    return getattr(check, name, default)

def _sla_field(entry, name, default=None):
    if isinstance(entry, dict):
        return entry.get(name, default)
    return getattr(entry, name, default)

def _sla_history(entry) -> list:
    """Normalize UP/DOWN history in chronological order."""
    raw = _sla_field(entry, "history", []) or []
    if not isinstance(raw, list):
        return []
    states = [str(item).upper() for item in raw]
    return [state for state in states if state in ("UP", "DOWN")][-SLA_HISTORY_MAX:]

def _category_str(value) -> str:
    return value.value if hasattr(value, "value") else str(value or "")

def _manifest_forensics(manifest) -> list:
    """[{id, question, max_points}] from the manifest's forensics block."""
    if manifest is None:
        return []
    forensics = getattr(manifest, "forensics", None)
    if forensics is None and isinstance(manifest, dict):
        forensics = manifest.get("forensics")
    out = []
    for fq in forensics or []:
        if isinstance(fq, dict):
            out.append({
                "id": fq.get("id"),
                "question": fq.get("question") or fq.get("id"),
                "max_points": fq.get("max_points", 0),
            })
        else:
            out.append({
                "id": getattr(fq, "id", None),
                "question": getattr(fq, "question", None) or getattr(fq, "id", None),
                "max_points": getattr(fq, "max_points", 0),
            })
    return out

def _submitted_answers(evidence) -> dict:
    """{check_id: submitted_bool} from collected evidence: non-blank under
    the same normalize_answer() answer_equals scores. Empty evidence → {}."""
    out = {}
    for e in evidence or []:
        if isinstance(e, dict):
            check_id = e.get("check_id")
            raw = e.get("raw")
        else:
            check_id = getattr(e, "check_id", None)
            raw = getattr(e, "raw", None)
        if not isinstance(check_id, str) or not check_id or check_id in out:
            continue
        answer = raw.get("answer") if isinstance(raw, dict) else None
        out[check_id] = bool(
            isinstance(answer, str) and normalize_answer(answer)
        )
    return out

def build_board(score, manifest, evidence=None) -> Board:
    """Derive the player-facing board from a scoring result + manifest.

    Pass `evidence` (what the score was computed from) when the caller holds
    it: it enables "submitted but not correct" — never a false warning when
    evidence is newer than the score (§13)."""
    manifest = manifest or {}
    theme = getattr(manifest, "theme", None)
    if theme is None and isinstance(manifest, dict):
        theme = manifest.get("theme")
    theme = theme or {}

    checks = _manifest_checks(manifest)
    lookup = {
        _check_field(c, "id"): {
            "type": _check_field(c, "type"),
            "display_title": _check_field(c, "display_title") or _check_field(c, "id"),
            "display_max_points": _check_field(c, "display_max_points", 0) or 0,
            "category": _category_str(_check_field(c, "category")),
            "is_sla": bool(_check_field(c, "is_sla", False)),
            "collect_params": _check_field(c, "collect_params", {}) or {},
        }
        for c in checks
    }

    forensics_meta = _manifest_forensics(manifest)
    forensics_ids = {f["id"] for f in forensics_meta}
    results_by_id = {r.check_id: r for r in (score.results or [])}

    fixed = []
    penalties = []
    for r in score.results or []:
        cat = _category_str(r.category)
        title = (getattr(r, "title", "") or "") or \
            (lookup.get(r.check_id, {}) or {}).get("display_title") or r.check_id
        if cat == "vuln":
            # Filter on passed, NOT awarded_points: a 0-point vuln still counts
            # as fixed. Failed vulns stay anonymous (positive-only board).
            # `is True`, not truthiness: a string "false" from an unvalidated
            # source must never read as passed (§13 positive-only board).
            if r.passed is True and r.check_id not in forensics_ids:
                fixed.append(FixedVuln(title=title, points=r.awarded_points))
        else:
            if r.awarded_points != 0:  # penalties are negative: != 0, not > 0
                penalties.append(ActivePenalty(title=title, points=r.awarded_points))

    # Manifest denominators: results only carry checks that ran; SLA entries
    # are engine-scored and never in results.
    hardening_checks = [
        info for cid, info in lookup.items()
        if cid not in forensics_ids and info["type"] != "forensics_answer"
        and not info["is_sla"]
    ]
    has_hardening = bool(hardening_checks)
    vulns_total = 0
    max_possible = 0
    for info in hardening_checks:
        if info["category"] == "vuln":
            vulns_total += 1
            max_possible += int(info["display_max_points"] or 0)
    if not lookup:
        has_hardening = any(r.check_id not in forensics_ids for r in score.results or [])
        vulns_total = sum(
            1 for r in score.results or []
            if _category_str(r.category) == "vuln" and r.check_id not in forensics_ids
        )
        max_possible = sum(max(0, r.awarded_points) for r in score.results or [])

    vulns_fixed = len(fixed)
    remaining = max(0, vulns_total - vulns_fixed)

    if max_possible <= 0:
        pct = int((vulns_fixed / vulns_total * 100) if vulns_total else 0)
    else:
        earned_positive = sum(v.points for v in fixed)
        pct = int((earned_positive / max_possible * 100) if max_possible else 0)
        if pct == 0 and vulns_total:
            pct = int((vulns_fixed / vulns_total * 100) if vulns_total else 0)
    pct = max(0, min(100, pct))

    submitted_by_id = _submitted_answers(evidence)
    forensics = []
    for f in forensics_meta:
        r = results_by_id.get(f["id"])
        spec_info = next(
            (info for cid, info in lookup.items()
             if cid == f["id"] and info["collect_params"]),
            None,
        )
        collect_params = (spec_info or {}).get("collect_params", {})
        forensics.append(ForensicsEntry(
            id=f["id"],
            question=f["question"],
            max_points=f["max_points"],
            ordinal=collect_params.get("ordinal", 0) or 0,
            answers_path=collect_params.get("path", "") or "",
            answered=(r is not None and r.passed is True),
            points=r.awarded_points if r is not None else 0,
            submitted=submitted_by_id.get(f["id"], False),
            graded=r is not None,
        ))
    forensics_earned = sum(1 for f in forensics if f.answered)
    forensics_submitted = sum(1 for f in forensics if f.submitted)

    accent = theme.get("accent")
    accent = str(accent) if accent and ACCENT_RE.match(str(accent)) else None

    # Honor gets None unless ranked forensics/SLA split is active.
    hardening_points = service_points = None
    forensics_points = getattr(score, "forensics_points", None)
    sla_status = getattr(score, "sla_status", None) or []
    if sla_status or forensics_points is not None:
        hardening_points, forensics_points, service_points = ranked_split(
            score.total, sla_status, forensics_points)

    manifest_services = getattr(manifest, "services", None)
    if manifest_services is None and isinstance(manifest, dict):
        manifest_services = manifest.get("services")
    service_titles = {cid: info["display_title"] for cid, info in lookup.items()
                      if info["is_sla"]}
    for svc in manifest_services or []:
        cid = _sla_field(svc, "check_id", "")
        disp = _sla_field(svc, "display", "")
        if cid and disp:
            service_titles[str(cid)] = str(disp)

    services = []
    observed = set()
    for s in sla_status:
        check_id = str(_sla_field(s, "check_id", "") or "")
        observed.add(check_id)
        try:
            accrued = int(_sla_field(s, "accrued_points", 0) or 0)
        except (TypeError, ValueError):
            accrued = 0
        title = (
            service_titles.get(check_id)
            or (lookup.get(check_id, {}) or {}).get("display_title")
            or check_id
        )
        services.append(ServiceEntry(
            check_id=check_id,
            title=title,
            state=str(_sla_field(s, "state", "") or "").upper(),
            accrued_points=accrued,
            history=_sla_history(s),
        ))
    services.extend(ServiceEntry(cid, title, "PENDING", 0)
                    for cid, title in service_titles.items() if cid not in observed)
    services_clean = sum(1 for s in services if s.state == "UP")

    return Board(
        title=theme.get("title") or getattr(score, "scenario_name", None)
        or (manifest.get("scenario_name") if isinstance(manifest, dict) else None)
        or "",
        organization=theme.get("organization"),
        accent=accent,
        total=score.total,
        max_possible=max_possible,
        progress_pct=pct,
        has_hardening=has_hardening,
        fixed=fixed,
        vulns_fixed=vulns_fixed,
        vulns_total=vulns_total,
        remaining=remaining,
        all_fixed=bool(vulns_total > 0 and vulns_fixed == vulns_total),
        penalties=penalties,
        forensics=forensics,
        forensics_earned=forensics_earned,
        forensics_submitted=forensics_submitted,
        services=services,
        services_clean=services_clean,
        hardening_points=hardening_points,
        service_points=service_points,
        forensics_points=forensics_points,
    )
