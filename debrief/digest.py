"""Facts layer for the debrief tool: read-only over the engine's SQLite db.

Every number is a fact the engine already scored and stored, re-read in one
pass per team; nothing is invented or extrapolated.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Optional

from common.evaluator import evaluate
from common.schema import Evidence, scoring_component

_TABLE_COLS_CACHE: dict[int, dict[str, frozenset[str]]] = {}
_TABLE_COLS_CACHE_MAX = 32
_KNOWN_TABLES = frozenset({"boxes", "audit_log", "scores", "run_slots",
                            "team_members", "competition_archives"})


def _table_columns(conn: sqlite3.Connection, table: str) -> frozenset[str]:
    """Return the column name set for `table`, cached once per connection."""
    if table not in _KNOWN_TABLES:
        raise ValueError(f"unexpected table {table!r}")
    key = id(conn)
    per_conn = _TABLE_COLS_CACHE.get(key)
    if per_conn is None:
        if len(_TABLE_COLS_CACHE) >= _TABLE_COLS_CACHE_MAX:
            _TABLE_COLS_CACHE.pop(next(iter(_TABLE_COLS_CACHE)))
        per_conn = {}
        _TABLE_COLS_CACHE[key] = per_conn
    cols = per_conn.get(table)
    if cols is None:
        cols = frozenset(
            r["name"] for r in conn.execute(
                f"SELECT name FROM pragma_table_info('{table}')"
            )
        )
        per_conn[table] = cols
    return cols


def _has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
    return column in _table_columns(conn, table)


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    uri = f"file:{db_path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _competitions(conn: sqlite3.Connection,
                  slug: Optional[str] = None) -> list[dict]:
    rows = [_row_dict(r) for r in conn.execute("SELECT * FROM competitions")]
    if _has_column(conn, "competition_archives", "competition_json"):
        rows.extend(json.loads(r["competition_json"]) for r in conn.execute(
            "SELECT competition_json FROM competition_archives"))
    known_ids = {c["id"] for c in rows if c.get("id")}
    for arch in _archived_competitions(conn):
        if arch.get("id") not in known_ids:
            rows.append(arch)
    if slug is not None:
        rows = [c for c in rows if c.get("slug") == slug]
    rows.sort(key=lambda c: c.get("created_at") or 0, reverse=True)
    return rows


def _archived_competitions(conn: sqlite3.Connection) -> list[dict]:
    """One pseudo-competition per competition_id still attached to a box. The
    row is gone but the append-only audit log outlived it: competition_delete
    carries the original slug."""
    if not _has_column(conn, "boxes", "competition_id"):
        return []
    names = _archived_audit_names(conn)
    out: dict[str, dict] = {}
    for row in conn.execute(
        "SELECT DISTINCT competition_id FROM boxes WHERE competition_id"
        " IS NOT NULL"
    ):
        comp_id = row["competition_id"]
        boxes = conn.execute(
            "SELECT scenario_name, scenario_version, MIN(t0) AS t0,"
            " MAX(t0) AS last_t0 FROM boxes WHERE competition_id = ?",
            (comp_id,),
        ).fetchall()
        box = dict(boxes[0]) if boxes else {}
        slug = names["slugs"].get(comp_id) or f"archived-{comp_id[:8]}"
        out[comp_id] = {
            "id": comp_id,
            "slug": slug,
            "name": slug,
            "scenario_name": box.get("scenario_name"),
            "scenario_version": box.get("scenario_version"),
            "max_players": 0,
            "status": "ended",
            "join_open": 0,
            "duration_s": 0,
            "workshop_pool_code": None,
            "workshop_pool_name": None,
            "created_at": box.get("t0"),
            "started_at": box.get("t0"),
            "ended_at": box.get("last_t0"),
        }
    return list(out.values())


def _archived_audit_names(conn: sqlite3.Connection) -> dict:
    """Slugs from competition_delete and display names from join_reserved audit
    details -- facts the engine recorded, never inferred."""
    slugs: dict[str, str] = {}
    names: dict[tuple, str] = {}
    if not _has_column(conn, "audit_log", "action"):
        return {"slugs": slugs, "names": names}
    for row in conn.execute(
        "SELECT competition_id, player_id, action, details_json"
        " FROM audit_log WHERE action IN"
        " ('competition_delete', 'join_reserved')"
    ):
        details = _json(row["details_json"])
        if row["action"] == "competition_delete":
            slug = details.get("slug")
            if row["competition_id"] and isinstance(slug, str) and slug:
                slugs[row["competition_id"]] = slug
        elif row["action"] == "join_reserved":
            name = details.get("name")
            key = (row["competition_id"], row["player_id"])
            if all(key) and isinstance(name, str) and name:
                names[key] = name
    return {"slugs": slugs, "names": names}


def _players_for(conn: sqlite3.Connection, competition_id: str) -> list[dict]:
    rows = [_row_dict(r) for r in conn.execute(
        "SELECT player_id, competition_id, display_name, display_name_norm,"
        " status, joined_at, started_at, ends_at, finished_at, box_id"
        " FROM players WHERE competition_id = ?"
        " ORDER BY joined_at, player_id",
        (competition_id,),
    )]
    if not rows and _has_column(conn, "competition_archives", "teams_json"):
        archive = conn.execute(
            "SELECT teams_json FROM competition_archives WHERE competition_id = ?",
            (competition_id,)).fetchone()
        if archive is not None:
            return sorted(json.loads(archive["teams_json"]),
                          key=lambda p: (p.get("joined_at") or 0, p["player_id"]))
    if not rows:
        rows = _archived_players(conn, competition_id)
    rows.sort(key=lambda p: (p.get("joined_at") or 0, p.get("player_id")))
    return rows


def _archived_players(conn: sqlite3.Connection,
                      competition_id: str) -> list[dict]:
    """Player facts rebuilt from the boxes that remain; display names from the
    audit log's join_reserved entries, box-id prefix as the stand-in."""
    names = _archived_audit_names(conn)["names"]
    boxes = conn.execute(
        "SELECT box_id, player_id, t0, competition_id FROM boxes"
        " WHERE competition_id = ? ORDER BY t0, box_id",
        (competition_id,),
    ).fetchall()
    out = {}
    for box in boxes:
        box_id = box["box_id"]
        player_id = box["player_id"] or box_id
        started = box["t0"]
        display = names.get((competition_id, player_id)) or f"box {box_id[:8]}"
        last = conn.execute(
            "SELECT MAX(received_at) AS last FROM checkins WHERE box_id = ?",
            (box_id,),
        ).fetchone()
        if player_id in out:
            continue
        out[player_id] = {
            "player_id": player_id,
            "competition_id": competition_id,
            "display_name": display,
            "display_name_norm": display.lower(),
            "status": "archived",
            "joined_at": started,
            "started_at": started,
            "ends_at": None,
            "finished_at": dict(last)["last"] if last else None,
            "box_id": box_id,
        }
    return list(out.values())


def _score_for(conn: sqlite3.Connection, box_id: str) -> Optional[dict]:
    columns = _table_columns(conn, "scores")
    selected = ("box_id, total, updated_at, first_scored_at,"
                " hardening_points, service_points, score_json")
    if "forensics_points" in columns:
        selected = selected.replace(
            "hardening_points,",
            "hardening_points, forensics_points,")
    if "ungraded_count" in columns:
        selected += ", ungraded_count"
    row = conn.execute(
        f"SELECT {selected} FROM scores WHERE box_id = ?", (box_id,)
    ).fetchone()
    if row is None:
        return None
    data = _row_dict(row)
    data.setdefault("ungraded_count", 0)
    data["score_json"] = _json(data.pop("score_json"))
    return data


def _checkins_for(conn: sqlite3.Connection, box_id: str,
                  limit: int = 2000) -> list[dict]:
    rows = conn.execute(
        "SELECT box_id, seq, received_at, bundle_json FROM checkins"
        " WHERE box_id = ? ORDER BY seq LIMIT ?",
        (box_id, limit),
    ).fetchall()
    out = []
    for row in rows:
        data = _row_dict(row)
        data["bundle"] = _json(data.pop("bundle_json"))
        out.append(data)
    return out


def _sla_state_for(conn: sqlite3.Connection, box_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT box_id, check_id, state, consec_ok, consec_fail,"
        " last_credited_at, accrued_points, history_json"
        " FROM sla_state WHERE box_id = ?",
        (box_id,),
    ).fetchall()
    return [_row_dict(r) for r in rows]


def _adversary_log_for(conn, box_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT box_id, event_id, action, issued_at, params_json,"
        " affects_check, restored_at"
        " FROM adversary_log WHERE box_id = ?"
        " AND action != 'wall_message'",
        (box_id,),
    ).fetchall()
    return [_row_dict(r) for r in rows]


def _row_dict(row: sqlite3.Row) -> dict:
    return {k: row[k] for k in row.keys()}


def _json(raw: Optional[str]) -> dict:
    try:
        return json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {}




def _player_boxes(conn: sqlite3.Connection, player: dict, comp: dict) -> list[tuple]:
    """[(scenario_name, scenario_version, box_id)] for single- or multi-box seats."""
    out = []
    if _has_column(conn, "run_slots", "box_id") and player.get("player_id"):
        rows = conn.execute(
            "SELECT scenario_name, scenario_version, box_id FROM run_slots "
            "WHERE player_id = ? AND box_id IS NOT NULL ORDER BY rowid ASC",
            (player["player_id"],),
        ).fetchall()
        out = [(r["scenario_name"], r["scenario_version"], r["box_id"])
               for r in rows if r["box_id"]]
    if not out and _has_column(conn, "boxes", "player_id") and player.get("player_id"):
        out = [(r["scenario_name"], r["scenario_version"], r["box_id"])
               for r in conn.execute(
                   "SELECT scenario_name, scenario_version, box_id FROM boxes "
                   "WHERE player_id = ? AND competition_id = ? ORDER BY enrolled_at, box_id",
                   (player["player_id"], comp["id"]))]
    if not out and player.get("box_id"):
        out = [(comp.get("scenario_name"), comp.get("scenario_version"), player["box_id"])]
    return out


def build_digest(db_path: Path,
                 competition_slug: Optional[str] = None) -> list[dict]:
    """Recompute debrief facts from the engine's store, one pass per team.

    Read-only; every number comes from the db — nothing invented or averaged."""
    conn = _connect_readonly(db_path)
    try:
        competitions = _competitions(conn)
        if competition_slug is not None:
            competitions = [
                comp for comp in competitions
                if comp.get("slug") == competition_slug
            ]
        if not competitions:
            raise ValueError(f"no competitions found in {db_path}")
        digests = []
        meta_cache: dict = {}
        for comp in competitions:
            comp_items = []
            for player in _players_for(conn, comp["id"]):
                boxes = _player_boxes(conn, player, comp)
                if not boxes:
                    continue
                comp_items.append((player, _team_facts(conn, player, comp,
                                                       meta_cache, boxes=boxes)))
            comp_items.sort(key=lambda pair: (
                -(pair[1]["team"]["score"]["total"] or 0),
                pair[0].get("started_at") or 0,
                pair[0].get("player_id") or "",
            ))
            rank_total = len(comp_items)
            all_totals = [item[1]["team"]["score"]["total"] or 0
                          for item in comp_items]
            for _player, fact in comp_items:
                t = fact["team"]["score"]["total"] or 0
                fact["team"]["rank"] = 1 + sum(1 for x in all_totals if x > t)
                fact["team"]["rank_total"] = rank_total
                fact["field"] = {"players_total": rank_total}
                digests.append(fact)
        return digests
    finally:
        _TABLE_COLS_CACHE.pop(id(conn), None)
        conn.close()


def _member_names(conn, player_id: Optional[str]) -> list[str]:
    """The seat's named roster (team_members), oldest first; empty when the seat
    has none or the store predates the table (any vintage, read-only)."""
    if not player_id:
        return []
    if not _has_column(conn, "team_members", "handle"):
        return []
    return [r["handle"] for r in conn.execute(
        "SELECT handle FROM team_members WHERE player_id = ?"
        " ORDER BY added_at ASC", (player_id,))]


def _team_facts(conn, player: dict, comp: dict,
                maxes_cache: Optional[dict] = None,
                *, boxes: Optional[list[tuple]] = None) -> dict:
    """One team's debrief facts, from the store's own records."""
    if boxes is None:
        boxes = _player_boxes(conn, player, comp)
    if maxes_cache is None:
        maxes_cache = {}

    multi = len(boxes) > 1
    total_pts = 0
    hardening_pts = 0
    service_pts = 0
    forensics_pts = 0
    scoring = set()
    ungraded_cnt = 0
    max_total_sum = 0
    has_rubric = False
    checkin_count = 0
    min_received = None
    max_received = None
    all_checks: list[dict] = []
    all_sla: list[dict] = []
    all_adv: list[dict] = []
    all_pool: list[dict] = []

    for s_name, s_ver, b_id in boxes:
        score = _score_for(conn, b_id) or {}
        total_pts += score.get("total", 0) or 0
        hardening_pts += score.get("hardening_points", 0) or 0
        service_pts += score.get("service_points", 0) or 0
        forensics_pts += score.get("forensics_points", 0) or 0
        ungraded_cnt += score.get("ungraded_count", 0) or 0

        key = (s_name, s_ver)
        if key not in maxes_cache:
            maxes_cache[key] = _rubric_meta(conn, s_name, s_ver)
        maxes, titles, components = maxes_cache[key]
        scoring.update(components)
        if maxes:
            has_rubric = True
            max_total_sum += _max_total(maxes)

        results = (score.get("score_json") or {}).get("results", [])
        prefix = f"{s_name}:" if multi and s_name else ""
        row = conn.execute(
            "SELECT COUNT(*), MIN(received_at), MAX(received_at)"
            " FROM checkins WHERE box_id = ? AND received_at IS NOT NULL",
            (b_id,),
        ).fetchone()
        if row and row[0]:
            checkin_count += int(row[0])
            lo, hi = row[1], row[2]
            if lo is not None and (min_received is None or lo < min_received):
                min_received = lo
            if hi is not None and (max_received is None or hi > max_received):
                max_received = hi
        all_checks.extend(_check_facts(results, maxes, titles, prefix=prefix))
        for sr in _sla_state_for(conn, b_id):
            if prefix:
                sr = dict(sr, check_id=f"{prefix}{sr.get('check_id')}")
            all_sla.append(sr)
        adv = _adversary_log_for(conn, b_id)
        for ar in adv:
            if prefix:
                ar = dict(ar, event_id=f"{prefix}{ar.get('event_id')}")
            all_adv.append(ar)
        all_pool.extend(_feedback_pool(results, adv, maxes, titles, prefix=prefix))

    if all_sla:
        scoring.add("services")
    run_minutes = (
        round((max_received - min_received) / 60, 1)
        if checkin_count and min_received is not None and max_received is not None
        else 0
    )
    return {
        "competition": dict(comp),
        "team": {
            "display_name": player.get("display_name"),
            "status": player.get("status"),
            "members": (player["members"] if "members" in player
                        else _member_names(conn, player.get("player_id"))),
            "run_minutes": run_minutes,
            "checkin_count": checkin_count,
            "ungraded_count": ungraded_cnt,
            "score": {
                "total": total_pts,
                "hardening_points": hardening_pts,
                "service_points": service_pts,
                "forensics_points": forensics_pts,
                "scoring": sorted(scoring),
                "max_total": max_total_sum if has_rubric else None,
            },
            "checks": all_checks,
            "services": _service_facts(all_sla),
            "incidents": _incident_facts(all_adv),
        },
        "feedback_pool": all_pool,
    }


def _rubric_meta(conn, scenario_name: Optional[str],
                 version: Optional[int]) -> tuple[dict, dict, set]:
    """Point maxima, titles and score components from the stored scenario."""
    if not scenario_name or version is None:
        return {}, {}, set()
    row = conn.execute(
        "SELECT rubric_json FROM scenarios"
        " WHERE scenario_name = ? AND scenario_version = ?",
        (scenario_name, version),
    ).fetchone()
    if row is None:
        return {}, {}, set()
    maxes = {}
    titles = {}
    scoring = set()
    for entry in _json(row["rubric_json"]).get("entries") or []:
        cid = entry.get("check_id")
        if not cid:
            continue
        scoring.add(scoring_component(entry.get("matcher"), entry.get("sla")))
        points = entry.get("points", 0)
        if isinstance(points, int) and points > 0:
            maxes[cid] = points
        dt = entry.get("display_title")
        if isinstance(dt, str) and dt.strip():
            titles[cid] = dt.strip()
    return maxes, titles, scoring


def _rubric_maxes(conn, scenario_name: Optional[str],
                  version: Optional[int]) -> dict:
    return _rubric_meta(conn, scenario_name, version)[0]


def _max_total(maxes: dict) -> int:
    return sum(maxes.values())


def _run_span(checkins: list[dict]) -> dict:
    """How long the box actually reported for, from its own check-ins."""
    stamps = [c.get("received_at") for c in checkins if c.get("received_at")]
    if not stamps:
        return {"minutes": 0, "checkins": 0}
    return {
        "minutes": round((max(stamps) - min(stamps)) / 60, 1),
        "checkins": len(stamps),
    }


def _check_facts(results: list[dict], maxes: dict,
                 titles: Optional[dict] = None,
                 *, prefix: str = "") -> list[dict]:
    """Per-check rows carrying the engine's own verdict (absent = never
    scored); ``max_points`` only while the run's rubric is still stored."""
    titles = titles or {}
    rows = []
    for entry in results:
        cid = entry.get("check_id")
        out_id = f"{prefix}{cid}" if prefix else cid
        human = titles.get(cid) or entry.get("title") or cid
        rows.append({
            "id": out_id,
            "title": f"{prefix}{human}" if (prefix and human == cid) else human,
            "category": entry.get("category"),
            "points": entry.get("awarded_points", 0),
            "max_points": maxes.get(cid),
            "solved": bool(entry.get("passed")),
        })
    return rows


def _service_facts(sla_rows: list[dict]) -> list[dict]:
    """Per-service facts from the SLA ledger, which is authoritative: report the
    engine's recorded health, never re-derive it from raw evidence. No
    run-long uptime % -- only the last SLA_HISTORY_MAX ticks are retained."""
    rows = []
    for rec in sla_rows:
        rows.append({
            "check_id": rec.get("check_id"),
            "state": rec.get("state"),
            "accrued_points": rec.get("accrued_points", 0),
            "recent_ticks": _ticks(rec.get("history_json")),
        })
    rows.sort(key=lambda r: r.get("check_id") or "")
    return rows


def _ticks(raw) -> list:
    if isinstance(raw, list):
        return [str(t) for t in raw]
    try:
        return [str(t) for t in json.loads(raw or "[]")]
    except (TypeError, json.JSONDecodeError):
        return []


def _incident_facts(adversary: list[dict]) -> list[dict]:
    """Incidents, or the runs the team handled."""
    return [
        {
            "event_id": row.get("event_id"),
            "action": row.get("action"),
            "restored": bool(row.get("restored_at")),
        }
        for row in adversary
    ]


def _feedback_pool(results: list[dict], adversary: list[dict],
                   maxes: dict, titles: Optional[dict] = None,
                   *, prefix: str = "") -> list[dict]:
    """What an LLM narrates from, misses first: narrate() may only pick among
    these ids, never an unlisted check."""
    titles = titles or {}
    pool = []
    for entry in results:
        if entry.get("passed"):
            continue
        cid = entry.get("check_id")
        out_id = f"{prefix}{cid}" if prefix else cid
        human = titles.get(cid) or entry.get("title") or out_id
        pool.append({
            "id": out_id,
            "kind": "hardening",
            "title": human,
            "points_lost": maxes.get(cid),
        })
    for row in adversary:
        if row.get("action") == "wall_message":
            continue
        eid = row.get("event_id")
        out_eid = f"{prefix}{eid}" if prefix else eid
        pool.append({
            "id": out_eid,
            "kind": "incident",
            "title": out_eid,
            "points_lost": 0,
        })
    return pool
