"""Typed tools for Huitz's admin and competition workflow APIs."""
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field

from admin_mcp.client import EngineClient, identifier

COMPETITIONS = "/admin/api/competitions"
OPERATIONS = "/admin/api/operations"
Positive = Annotated[int, Field(strict=True, ge=1)]
NonNegative = Annotated[int, Field(strict=True, ge=0)]
WarmCount = Annotated[int, Field(strict=True, ge=1, le=200)]
PlayerAction = Literal["recover-seat", "reissue", "retry-claim", "release_box",
                       "disqualify", "reinstate", "remove"]
AccessMethod = Literal["rdp", "ssh", "vnc"]


class ScenarioSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, Field(min_length=1)]
    version: NonNegative | None = None


class CompetitionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, Field(min_length=1)]
    scenarios: Annotated[list[ScenarioSelection], Field(min_length=1)]
    slug: str | None = None
    max_players: Positive = 32
    max_team_members: Positive = 10
    duration_s: Annotated[int, Field(strict=True, ge=60)] = 7200
    accent: str | None = None
    join_instructions: str | None = None
    auto_end: bool = False
    separate_team_networks: bool = False


class PoolOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")
    template_vm_id: Positive
    template_vm_access_method: AccessMethod | None = None
    template_vm_username: str | None = None
    template_vm_password: str | None = Field(default=None, repr=False)
    vm_count: NonNegative | None = None
    guac_link_ttl_seconds: Annotated[int, Field(strict=True, ge=60)] | None = None
    group: Literal["Workshop", "Challenge", "Generic"] | None = None
    reprovision: bool = False


def server_for(client: EngineClient, profile: str = "admin") -> FastMCP:
    server = FastMCP("huitz")
    tool = server.tool

    def admin_tool(function):
        return tool()(function) if profile == "admin" else function

    def comp_path(competition_id):
        return f"{COMPETITIONS}/{identifier(competition_id)}"

    def comp_action(competition_id, action, **fields):
        return client.post(f"{comp_path(competition_id)}/{action}", fields)

    @tool()
    def list_scenarios() -> dict[str, Any]:
        """List current scenario names and versions on the engine."""
        return client.get("/admin/api/scenarios")

    @tool()
    def list_competitions() -> dict[str, Any]:
        """List competitions and their IDs and lifecycle state."""
        return {"competitions": client.get(COMPETITIONS)}

    @tool()
    def get_competition(competition_id: str, include_hidden: bool = False) -> dict[str, Any]:
        """Inspect a competition's state, roster, run slots, and standings."""
        suffix = "?include_hidden=1" if include_hidden else ""
        data = client.get(comp_path(competition_id) + suffix)
        for player in data["players"]:
            player.pop("claim_url", None)
            for slot in player["slots"]:
                slot.pop("claim_url", None)
        return data

    @tool()
    def deploy_competition(settings: CompetitionSettings, warm_count: WarmCount) -> dict[str, Any]:
        """Create, warm, and start a competition. Set an explicit slug to identify the request."""
        return client.post(f"{OPERATIONS}/deploy", {
            **settings.model_dump(exclude_none=True), "warm_count": warm_count,
        }, status_tool="list_competitions")

    @tool()
    def teardown_competition(competition_id: str) -> dict[str, Any]:
        """End a competition and track pool cleanup. Keep its results and record."""
        return client.post(f"{OPERATIONS}/teardown", {"competition_id": identifier(competition_id)})

    @tool()
    def get_operation_status(operation_id: str) -> dict[str, Any]:
        """Read the progress or final result of a deployment or teardown."""
        return client.get(f"{OPERATIONS}/{identifier(operation_id)}")

    @admin_tool
    def get_engine_status() -> dict[str, Any]:
        """Read the engine build, health, and live competition count.

        ``health.graceful_stop`` says whether a restart drains (finishes the
        work in flight) rather than cutting it, and ``health.started_at`` /
        ``health.commit`` identify the process answering — a deploy over a live
        field is supported, so check these before assuming a swap landed."""
        return {"build": client.get("/admin/api/build"), "health": client.get("/health")}

    @admin_tool
    def get_team_network_status(refresh: bool = False) -> dict[str, Any]:
        """Check whether the workshop portal or engine Proxmox API key has
        access to dynamically create per-team Proxmox networks."""
        suffix = "?refresh=1" if refresh else ""
        return client.get("/admin/api/proxmox/access" + suffix)

    @admin_tool
    def get_competition_networks(competition_id: str) -> dict[str, Any]:
        """Inspect per-team Proxmox network isolation state and VNets for a competition."""
        return client.get(f"{comp_path(competition_id)}/networks")

    @admin_tool
    def create_competition(settings: CompetitionSettings) -> dict[str, Any]:
        """Create a draft from an ordered scenario lineup."""
        return client.post(COMPETITIONS, settings.model_dump(exclude_none=True),
                           status_tool="list_competitions")

    @admin_tool
    def start_competition(competition_id: str) -> dict[str, Any]:
        """Start a draft and open its joins."""
        return comp_action(competition_id, "start")

    @admin_tool
    def end_competition(competition_id: str) -> dict[str, Any]:
        """End a live competition or discard a draft. Report pending cleanup."""
        return comp_action(competition_id, "end")

    @admin_tool
    def rerun_competition(competition_id: str) -> dict[str, Any]:
        """Create a fresh draft with the settings of an ended competition."""
        return client.post(f"{comp_path(competition_id)}/rerun", {},
                           status_tool="list_competitions")

    @admin_tool
    def delete_competition(competition_id: str) -> dict[str, Any]:
        """Delete an ended competition after its pools have been cleaned up."""
        return comp_action(competition_id, "delete")

    @admin_tool
    def set_joins(competition_id: str, join_open: bool) -> dict[str, Any]:
        """Open or close joins for a live competition."""
        return comp_action(competition_id, "open-join" if join_open else "close-join")

    @admin_tool
    def set_leaderboard_visibility(competition_id: str, hidden: bool) -> dict[str, Any]:
        """Hide or show the competition leaderboard."""
        return comp_action(competition_id, "leaderboard-visibility", hidden="1" if hidden else "0")

    @admin_tool
    def set_auto_end(competition_id: str, enabled: bool) -> dict[str, Any]:
        """Set whether Huitz ends the competition when all runs finish."""
        return comp_action(competition_id, "toggle-auto-end", enabled=enabled)

    @admin_tool
    def set_separate_team_networks(competition_id: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable isolated per-team Proxmox networks on a draft competition."""
        return comp_action(competition_id, "toggle-team-networks", enabled=enabled)

    @admin_tool
    def extend_competition(competition_id: str, minutes: Annotated[int, Field(ge=1, le=360)]) -> dict[str, Any]:
        """Extend live run deadlines by the requested overtime in minutes."""
        return comp_action(competition_id, "extend", minutes=minutes)

    @admin_tool
    def set_scheduled_end(competition_id: str, ends_at: str | None = None) -> dict[str, Any]:
        """Set an engine-local deadline (YYYY-MM-DDTHH:MM). Omit it to clear the deadline."""
        return comp_action(competition_id, "schedule-end", ends_at=ends_at or "")

    @admin_tool
    def pause_competition(competition_id: str) -> dict[str, Any]:
        """Freeze a live competition: scoring, SLA, adversary, claims and sweeps stop.

        The engine freeze lands before the portal is touched, so a portal
        failure leaves the event safely unscored and retryable (``cut_failed``).
        This is a scoring/access freeze, not a run-clock pause."""
        return comp_action(competition_id, "pause")

    @admin_tool
    def resume_competition(competition_id: str) -> dict[str, Any]:
        """Resume a paused competition, giving the paused interval back as overtime.

        Resume restores pool VMs first, then applies the exact paused interval
        on the engine receipt clock (run deadlines, scheduled end, SLA credits).
        A second resume is refused, and scheduling an end while paused is
        refused until resumed."""
        return comp_action(competition_id, "resume")

    @admin_tool
    def warm_competition(competition_id: str, count: WarmCount) -> dict[str, Any]:
        """Queue pre-deployment of boxes for each lineup entry."""
        return client.post(f"{comp_path(competition_id)}/warm", {"count": count},
                           status_tool="get_warm_status")

    @admin_tool
    def get_warm_status(competition_id: str) -> dict[str, Any]:
        """Check the competition's warm job progress."""
        return client.get(f"{comp_path(competition_id)}/warm")

    @admin_tool
    def get_pool_status(competition_id: str) -> dict[str, Any]:
        """Read pool ownership, readiness, VM state, and effective settings per entry."""
        status = client.get(f"{comp_path(competition_id)}/pool")
        status.pop("portal_pools", None)
        return status

    @admin_tool
    def list_portal_pools(competition_id: str) -> dict[str, Any]:
        """List workshop pools that an admin can consider pinning."""
        state = client.get(f"{comp_path(competition_id)}/pool")
        return {key: state[key] for key in ("portal_available", "portal_error", "portal_pools")}

    @admin_tool
    def pin_pool(competition_id: str, pool_code: str, scenario_name: str | None = None) -> dict[str, Any]:
        """Pin an existing eligible pool to a lineup entry."""
        return comp_action(competition_id, "pool", mode="pin", pool_code=pool_code,
                           scenario_name=scenario_name or "")

    @admin_tool
    def clear_pool_pin(competition_id: str, scenario_name: str | None = None) -> dict[str, Any]:
        """Clear one lineup entry's pool pin, or clear all pins if omitted."""
        return comp_action(competition_id, "pool", mode="clear", scenario_name=scenario_name or "")

    @admin_tool
    def set_pool_override(competition_id: str, settings: PoolOverride,
                          scenario_name: str | None = None) -> dict[str, Any]:
        """Override provisioning settings for a lineup entry and optionally reprovision."""
        return comp_action(competition_id, "pool", mode="override", scenario_name=scenario_name or "",
                           **settings.model_dump(exclude_none=True))

    @admin_tool
    def reset_pool_override(competition_id: str, scenario_name: str | None = None) -> dict[str, Any]:
        """Reset a lineup entry to the scenario's provisioning defaults."""
        return comp_action(competition_id, "pool", mode="reset_override",
                           scenario_name=scenario_name or "")

    @admin_tool
    def manage_player(player_id: str, action: PlayerAction) -> dict[str, Any]:
        """Manage a seat, its join or recovery code, its VM claim, or its standings eligibility."""
        return client.post(f"/admin/players/{identifier(player_id)}/{action}", {},
                           status_tool="get_competition using the player's competition ID")

    @admin_tool
    def get_player_box_links(competition_id: str, player_id: str) -> dict[str, Any]:
        """Retrieve the operator-visible console claim links for a specified player."""
        player_id = identifier(player_id)
        data = client.get(comp_path(competition_id))
        for player in data["players"]:
            if player["player_id"] == player_id:
                return {"player_id": player_id, "claim_url": player["claim_url"],
                        "slots": [{"scenario_name": slot["scenario_name"],
                                   "claim_url": slot["claim_url"]} for slot in player["slots"]]}
        raise ToolError("Player not found in this competition.")

    @admin_tool
    def export_results(competition_id: str) -> dict[str, Any]:
        """Return the competition results CSV using the engine's existing export."""
        return client.get(f"{comp_path(competition_id)}/export.csv", csv=True)

    @admin_tool
    def import_scenario(record: dict) -> dict[str, Any]:
        """Import a compiled engine scenario record into the serving cache."""
        return client.post("/admin/scenarios", record, status_tool="list_scenarios")

    @admin_tool
    def mint_enrollment_token(scenario_name: str, ttl_s: Annotated[float, Field(gt=0, allow_inf_nan=False)] = 3600) -> dict[str, Any]:
        """Mint a one-time ranked enrollment token for the named scenario."""
        return client.post("/admin/tokens", {"scenario_name": scenario_name, "ttl_s": ttl_s},
                           status_tool="the enrollment workflow")

    @admin_tool
    def list_audit(competition: str | None = None,
                   limit: Annotated[int, Field(ge=1, le=1000)] = 25) -> dict[str, Any]:
        """Read recent admin and system audit events, optionally by competition ID or slug."""
        query = {"limit": limit}
        if competition is not None:
            query["competition"] = competition
        return client.get(f"/admin/api/audit?{urlencode(query)}")

    return server
