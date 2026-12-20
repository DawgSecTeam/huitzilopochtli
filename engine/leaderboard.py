"""GET /leaderboard aggregation. See architecture.md §11.4.

Several competitions may be live at once, so a competition must be selected
explicitly: boards are never silently merged across competitions.
"""
from engine import competition as competition_mod
from engine.store import Store


def get_leaderboard(store: Store, scenario_name: str) -> list:
    rows = store.get_scores(scenario_name)
    result = []
    previous_total = None
    previous_rank = 0
    for position, row in enumerate(rows, start=1):
        # Match the competition scoreboard: equal totals share the standard
        # competition rank (1, 2, 2, 4), rather than exposing row order as
        # though it were a sporting tiebreak.
        if row.total != previous_total:
            previous_rank = position
            previous_total = row.total
        result.append({
            "rank": previous_rank,
            "box_id": row.box_id,
            "scenario_name": row.scenario_name,
            "total": row.total,
            "updated_at": row.updated_at,
        })
    return result


def competitions_for_scenario(store: Store, scenario_name: str) -> list:
    out = []
    for c in store.list_competitions():
        if c.status not in ("live", "ended"):
            continue
        lineup_names = {name for name, _ver in store.get_competition_scenarios(c.id)}
        if c.scenario_name == scenario_name or scenario_name in lineup_names:
            out.append(c)
    return out


def get_competition_leaderboard(store: Store, comp,
                                *, include_ids: bool = False,
                                include_hidden: bool = False) -> list:
    """A competition's board in the legacy ``/leaderboard`` row shape.

    Equal totals share a rank, matching the competition pages (standard
    competition ranking: 1, 2, 2, 4). Internal IDs (``player_id``, ``box_id``)
    are omitted on unauthenticated public calls, and ``include_hidden`` lets an
    admin read a board the player site is not showing.
    """
    board = competition_mod.leaderboard_payload(
        store, comp, include_hidden=include_hidden)["leaderboard"]
    by_player = {p.player_id: p for p in store.list_players(comp.id)}
    rows = []
    for row in board:
        player = by_player.get(row["player_id"])
        item = {
            "rank": row["rank"],
            "player_name": row["name"],
            "scenario_name": comp.scenario_name,
            "competition_id": comp.id,
            "competition_slug": comp.slug,
            "total": row["total"],
            "hardening_points": row["hardening_points"],
            "service_points": row["service_points"],
            "forensics_points": row["forensics_points"],
            "updated_at": row["last_checkin"],
            "status": row["status"],
        }
        if include_ids:
            item["player_id"] = row["player_id"]
            item["box_id"] = player.box_id if player is not None else None
        rows.append(item)
    return rows
