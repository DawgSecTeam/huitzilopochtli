"""SQLite schema for engine/store.py. See architecture.md §11.2."""
import re
import sqlite3


SCHEMA = """
CREATE TABLE IF NOT EXISTS boxes (
    box_id TEXT PRIMARY KEY,
    public_key TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    scenario_version INTEGER NOT NULL DEFAULT 0,
    enrolled_at REAL NOT NULL,
    last_seq INTEGER NOT NULL,
    last_boot_id TEXT,
    t0 REAL,
    competition_id TEXT,
    player_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_boxes_competition ON boxes(competition_id);
CREATE INDEX IF NOT EXISTS idx_boxes_player ON boxes(player_id);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token TEXT PRIMARY KEY,
    scenario_name TEXT NOT NULL,
    expires_at REAL NOT NULL,
    consumed_at REAL
);

CREATE TABLE IF NOT EXISTS checkins (
    box_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    received_at REAL NOT NULL,
    bundle_json TEXT NOT NULL,
    sig BLOB,
    UNIQUE(box_id, seq)
);

CREATE TABLE IF NOT EXISTS sla_state (
    box_id TEXT NOT NULL,
    check_id TEXT NOT NULL,
    state TEXT NOT NULL,
    consec_ok INTEGER NOT NULL,
    consec_fail INTEGER NOT NULL,
    last_credited_at REAL NOT NULL,
    accrued_points INTEGER NOT NULL,
    history_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (box_id, check_id)
);
CREATE TABLE IF NOT EXISTS scores (
    box_id TEXT PRIMARY KEY,
    scenario_name TEXT NOT NULL,
    total INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    first_scored_at REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scores_scenario
    ON scores(scenario_name, total DESC, updated_at ASC, box_id ASC);

CREATE TABLE IF NOT EXISTS adversary_log (
    box_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    action TEXT NOT NULL,
    issued_at REAL NOT NULL,
    params_json TEXT NOT NULL,
    fire_time REAL,
    affects_check TEXT,
    restored_at REAL
);

    -- Ensure a directive fires at most once per (box, event).
    CREATE UNIQUE INDEX IF NOT EXISTS idx_adversary_log_box_event
        ON adversary_log (box_id, event_id);

CREATE TABLE IF NOT EXISTS scenarios (
    scenario_name TEXT NOT NULL,
    scenario_version INTEGER NOT NULL,
    rubric_json TEXT NOT NULL,
    adversary_json TEXT NOT NULL,
    uploaded_at REAL NOT NULL,
    services_json TEXT NOT NULL DEFAULT '[]',
    pool_json TEXT,
    PRIMARY KEY (scenario_name, scenario_version)
);

CREATE TABLE IF NOT EXISTS engine_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Ranked competition mode (v1.1). All additive; legacy rows keep NULL
-- competition_id/player_id and retain the pre-competition behavior.
CREATE TABLE IF NOT EXISTS competitions (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    scenario_version INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    join_open INTEGER NOT NULL DEFAULT 0,
    max_players INTEGER NOT NULL,
    -- Hard cap on the named roster per seat (a seat IS a team; teammates
    -- self-register through its link or are added by hand). max_players
    -- caps seats, this caps people per seat.
    max_team_members INTEGER NOT NULL DEFAULT 10,
    duration_s INTEGER NOT NULL,
    workshop_pool_code TEXT,
    -- The portal pool name this competition's entry provisioned. A pool the
    -- engine creates is named huitz-ranked-<competition-id>-<lineup-entry-id>
    -- (engine/pools.py:managed_pool_name); the legacy huitz-ranked-<slug>
    -- form survives only when the engine adopts an operator-created pool.
    -- Stored rather than derived so teardown ownership survives a slug change
    -- and a sibling slug (demo vs demo-2) can never match by prefix.
    workshop_pool_name TEXT,
    -- End automatically once joins are closed and every run has finished
    -- (multi-event hygiene: a forgotten live competition pins a whole pool).
    auto_end INTEGER NOT NULL DEFAULT 0,
    -- Wall-clock time (engine receipt clock) at which the competition ends
    -- itself: every run still in progress stops and the pool is torn down,
    -- exactly as if an admin had pressed End. NULL = not scheduled.
    scheduled_end_at REAL,
    -- Competition-wide pause (engine freeze + portal VM cut). Non-NULL while
    -- scoring, sweeps and access are frozen; resume shifts every deadline and
    -- schedule by the paused receipt-time interval. pause_state tracks the
    -- portal cut: none|pausing|paused|cut_failed|resuming|resume_failed.
    paused_at REAL,
    pause_state TEXT NOT NULL DEFAULT 'none',
    pause_error TEXT,
    pause_total_s REAL NOT NULL DEFAULT 0,
    theme_json TEXT,
    join_instructions TEXT,
    leaderboard_hidden INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    started_at REAL,
    ended_at REAL,
    CHECK (status IN ('draft','live','ended'))
);

CREATE TABLE IF NOT EXISTS players (
    player_id TEXT PRIMARY KEY,
    competition_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    display_name_norm TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'invited',
    join_code_hash TEXT,
    join_code_plain TEXT,
    join_code_expires_at REAL,
    joined_at REAL NOT NULL,
    started_at REAL,
    ends_at REAL,
    finished_at REAL,
    box_id TEXT,
    claim_url TEXT,
    claim_uid TEXT,
    claim_ticket TEXT,
    claim_expires_at REAL,
    claim_error TEXT,
    claim_attempts INTEGER NOT NULL DEFAULT 0,
    claim_last_attempt_at REAL,
    claim_last_poll_at REAL,
    -- When this run's VM was released (post-run access window expired or an
    -- admin release). NULL while the box is still out.
    box_released_at REAL,
    -- Receipt-time overlap of this seat with competition pauses: added to the
    -- seat's adversary schedule anchor (t0) on resume so suspended windows
    -- do not fire as a burst.
    pause_offset_s REAL NOT NULL DEFAULT 0,
    -- v1.2 teams: long-lived per-seat link token so any member's browser can
    -- reach the run (the one-time join code binds the box, not the people).
    team_token_hash TEXT,
    team_token_plain TEXT,
    UNIQUE (competition_id, display_name_norm)
);

CREATE TABLE IF NOT EXISTS team_members (
    player_id TEXT NOT NULL,
    handle TEXT NOT NULL,
    -- Case-folded, whitespace-collapsed handle: self-serve joins dedup on
    -- it, so "Anne D" and "anne d" are one member (the display form kept
    -- in handle is whichever spelling joined first).
    handle_norm TEXT NOT NULL,
    added_at REAL NOT NULL,
    PRIMARY KEY (player_id, handle_norm)
);

CREATE TABLE IF NOT EXISTS player_sessions (
    session_id TEXT PRIMARY KEY,
    player_id TEXT NOT NULL REFERENCES players(player_id) ON DELETE CASCADE,
    handle_norm TEXT,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_player_sessions_member
    ON player_sessions(player_id, handle_norm);

CREATE TABLE IF NOT EXISTS competition_archives (
    competition_id TEXT PRIMARY KEY,
    competition_json TEXT NOT NULL,
    teams_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS player_boxes (
    player_id TEXT NOT NULL,
    box_id TEXT NOT NULL,
    bound_at REAL NOT NULL,
    unbound_at REAL,
    reason TEXT,
    PRIMARY KEY (player_id, box_id)
);

-- Multi-box competitions (v1.2). All three tables are additive: a
-- single-scenario competition has exactly one row in each, equal to the
-- mirror columns it also keeps (competitions.scenario_name/_version,
-- players.box_id/claim_*, competitions.workshop_pool_*), so every pre-v1.2
-- reader sees precisely what it saw before.
--
-- The lineup: which scenarios a competition hands out, position-ordered.
-- Entry 0 is the "primary" scenario whose mirrors the legacy columns carry.
CREATE TABLE IF NOT EXISTS competition_scenarios (
    competition_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    scenario_version INTEGER NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (competition_id, scenario_name)
);

-- Per (seat, lineup entry) bind + claim state; the box's own rubric stays
-- keyed by its enrolled scenario (the boxes table), so nothing here scores.
-- status mirrors the players vocabulary; the clock stays on players (one
-- team clock governs every box of the seat).
CREATE TABLE IF NOT EXISTS run_slots (
    slot_id TEXT PRIMARY KEY,
    player_id TEXT NOT NULL,
    competition_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    scenario_version INTEGER NOT NULL DEFAULT 1,
    box_id TEXT,
    status TEXT NOT NULL DEFAULT 'invited',
    bound_at REAL,
    box_released_at REAL,
    claim_url TEXT,
    claim_uid TEXT,
    claim_ticket TEXT,
    claim_expires_at REAL,
    claim_error TEXT,
    claim_attempts INTEGER NOT NULL DEFAULT 0,
    claim_last_attempt_at REAL,
    claim_last_poll_at REAL,
    UNIQUE (player_id, scenario_name)
);
CREATE INDEX IF NOT EXISTS idx_run_slots_box ON run_slots(box_id);
CREATE INDEX IF NOT EXISTS idx_run_slots_comp ON run_slots(competition_id);

-- Per-scenario pool pins. The pool NAME keeps the exact full stored string
-- as its teardown anchor (one pool per competition-scenario). The name is
-- whatever the pin was created with: managed pools are named
-- huitz-ranked-<competition-id>-<lineup-entry-id>, and the legacy
-- huitz-ranked-<slug> form appears only on an adopted operator pool.
CREATE TABLE IF NOT EXISTS competition_pools (
    competition_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    pool_code TEXT,
    pool_name TEXT,
    pinned_at REAL,
    pool_spec_json TEXT,
    owned INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (competition_id, scenario_name)
);

CREATE TABLE IF NOT EXISTS retired_competition_pools (
    id INTEGER PRIMARY KEY,
    competition_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    pool_code TEXT,
    pool_name TEXT,
    pinned_at REAL NOT NULL,
    owned INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retired_competition_pools
    ON retired_competition_pools(competition_id);

CREATE TABLE IF NOT EXISTS workshop_releases (
    uid TEXT PRIMARY KEY,
    competition_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workshop_tickets_to_release (
    ticket TEXT PRIMARY KEY,
    competition_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    session_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    competition_id TEXT,
    player_id TEXT,
    details_json TEXT,
    remote_addr TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_log_competition ON audit_log(competition_id);

-- Audit history is evidence: application code appends rows but cannot rewrite
-- or remove them through ordinary SQL.  The migration layer rebuilds legacy
-- tables and recreates these triggers after copying their rows.
CREATE TRIGGER IF NOT EXISTS audit_log_append_only_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_log_append_only_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TABLE IF NOT EXISTS admin_operations (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_json TEXT NOT NULL,
    competition_id TEXT NOT NULL,
    status TEXT NOT NULL,
    step TEXT NOT NULL,
    error TEXT,
    UNIQUE (kind, request_key)
);
"""


def _without_comments(statement: str) -> str:
    return re.sub(r"--[^\n]*", "", statement)


def _table_name(statement: str):
    match = re.search(
        r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`[]?([A-Za-z_][A-Za-z0-9_]*)",
        _without_comments(statement),
        re.IGNORECASE,
    )
    return match.group(1) if match else None


def schema_statements():
    """Split the schema without relying on executescript's ordering.

    In particular, table creation must precede migrations while index creation
    must follow them: an old database can have a table without a column that a
    later index references.
    """
    statements = []
    pending = ""
    for line in SCHEMA.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            if _without_comments(pending).strip():
                statements.append(pending)
            pending = ""
    if _without_comments(pending).strip():
        statements.append(pending)
    return statements


def schema_table_statements():
    return [s for s in schema_statements() if _table_name(s) is not None]


def schema_deferred_statements():
    return [s for s in schema_statements() if _table_name(s) is None]


def schema_table_names():
    return [_table_name(s) for s in schema_table_statements()]


def schema_table_columns():
    """Return the current schema's column metadata, keyed by table/column."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    try:
        for statement in schema_table_statements():
            connection.execute(statement)
        return {
            table: {
                row["name"]: dict(row)
                for row in connection.execute(f'PRAGMA table_info("{table}")')
            }
            for table in schema_table_names()
        }
    finally:
        connection.close()
