"""Dataclass records and exceptions for engine.store."""
from dataclasses import dataclass, field
from typing import Optional


def normalize_name(name: str) -> str:
    return " ".join(str(name).strip().lower().split())


@dataclass
class BoxRecord:
    box_id: str
    public_key: str
    scenario_name: str
    scenario_version: int
    enrolled_at: float
    last_seq: int
    last_boot_id: Optional[str]
    t0: Optional[float]
    competition_id: Optional[str] = None
    player_id: Optional[str] = None


@dataclass
class SlaStateRecord:
    box_id: str
    check_id: str
    state: str  # "UP" | "DOWN"
    consec_ok: int
    consec_fail: int
    last_credited_at: float
    accrued_points: int
    last_observed_at: float = 0.0
    last_changed_at: float = 0.0
    history: list = field(default_factory=list)  # list[str], oldest -> newest


@dataclass
class ScoreRow:
    box_id: str
    scenario_name: str
    total: int
    updated_at: float
    first_scored_at: float = 0.0
    hardening_points: int = 0
    service_points: int = 0
    forensics_points: int = 0


@dataclass
class CompetitionRecord:
    id: str
    slug: str
    name: str
    scenario_name: str
    scenario_version: int
    status: str
    join_open: bool
    max_players: int
    duration_s: int
    workshop_pool_code: Optional[str]
    theme_json: Optional[str]
    join_instructions: Optional[str]
    created_at: float
    started_at: Optional[float]
    ended_at: Optional[float]
    #: Portal pool name this competition owns; None = legacy row (derive from
    #: the slug) or unpinned. Teardown matches on it, never a slug prefix.
    workshop_pool_name: Optional[str] = None
    #: End automatically once joins are closed and every run has finished.
    auto_end: bool = False
    #: Wall-clock time (engine receipt clock) at which the competition ends
    #: itself (runs still in progress stop, pool torn down); None = none set.
    scheduled_end_at: Optional[float] = None
    leaderboard_hidden: bool = False
    #: Engine receipt time the competition freeze began; None = not paused.
    #: While set, check-ins are not scored, sweeps do not run claims/releases/
    #: end logic, and access links are refused.
    paused_at: Optional[float] = None
    #: Portal VM-cut progress: none|pausing|paused|cut_failed|resuming|
    #: resume_failed. No scoring happens in any state while paused_at is set.
    pause_state: str = "none"
    pause_error: Optional[str] = None
    #: Accumulated paused receipt seconds (audit/UI summary).
    pause_total_s: float = 0.0
    #: Hard cap on the named roster per seat (teammates self-register via
    #: the team link or are added by hand); max_players caps seats.
    max_team_members: int = 10
    #: Optional per-team isolated Proxmox network (portal-managed or dynamic SDN VNet).
    separate_team_networks: bool = False


@dataclass
class PlayerRecord:
    player_id: str
    competition_id: str
    display_name: str
    display_name_norm: str
    status: str
    join_code_hash: Optional[str]
    join_code_plain: Optional[str]
    join_code_expires_at: Optional[float]
    joined_at: float
    started_at: Optional[float]
    ends_at: Optional[float]
    finished_at: Optional[float]
    box_id: Optional[str]
    claim_url: Optional[str]
    claim_uid: Optional[str]
    claim_ticket: Optional[str]
    claim_expires_at: Optional[float]
    claim_error: Optional[str] = None
    claim_attempts: int = 0
    claim_last_attempt_at: Optional[float] = None
    claim_last_poll_at: Optional[float] = None
    #: When the run's VM was released (teardown after the post-run window, or
    #: an admin release). Set means the box is gone: the sweeper must not
    #: release again and Extend must not resume a headless run.
    box_released_at: Optional[float] = None
    #: Receipt-time overlap of this seat with competition pauses, added to the
    #: adversary schedule anchor on resume (one offset per seat).
    pause_offset_s: float = 0.0
    team_token_hash: Optional[str] = None
    team_token_plain: Optional[str] = None


@dataclass
class RunSlotRecord:
    """One (seat, lineup entry): a player's box for one scenario. The run clock
    deliberately is NOT here -- it lives on players (one team clock per seat)."""
    slot_id: str
    player_id: str
    competition_id: str
    scenario_name: str
    scenario_version: int
    box_id: Optional[str]
    status: str
    bound_at: Optional[float] = None
    box_released_at: Optional[float] = None
    claim_url: Optional[str] = None
    claim_uid: Optional[str] = None
    claim_ticket: Optional[str] = None
    claim_expires_at: Optional[float] = None
    claim_error: Optional[str] = None
    claim_attempts: int = 0
    claim_last_attempt_at: Optional[float] = None
    claim_last_poll_at: Optional[float] = None
    claim_vmid: Optional[int] = None
    network_attached_at: Optional[float] = None
    network_error: Optional[str] = None


@dataclass
class TeamNetworkRecord:
    """One dynamically created Proxmox/portal network owned by a team seat."""
    network_id: str
    competition_id: str
    player_id: str
    backend: str          # "portal" | "proxmox"
    zone: Optional[str]
    tag: Optional[int]
    subnet: Optional[str]
    nic: str
    status: str           # "pending" | "ready" | "deleting" | "deleted" | "error"
    error: Optional[str]
    created_at: float
    deleted_at: Optional[float] = None


@dataclass
class AuditRecord:
    id: int
    ts: float
    actor: str
    action: str
    competition_id: Optional[str]
    player_id: Optional[str]
    details_json: Optional[str]
    remote_addr: Optional[str]


@dataclass
class AdminSessionRecord:
    session_hash: str
    username: str
    csrf_token: str
    created_at: float
    expires_at: float




class JoinCodeCollision(Exception):
    """A generated join code collided with an existing one (unique index)."""


