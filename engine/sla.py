"""SLA ledger & hysteresis. See architecture.md §11.3."""
import math

from typing import Optional

from common.schema import SlaParams
from engine.store import SlaStateRecord, Store


def _credit_up_window(rec: SlaStateRecord, sla_params: SlaParams, until: float) -> None:
    if sla_params.interval_s <= 0:
        return
    elapsed = until - rec.last_credited_at
    if elapsed <= 0:
        return
    eligible = math.floor(elapsed / sla_params.interval_s)
    intervals = min(eligible, sla_params.max_intervals_per_checkin)
    rec.accrued_points += intervals * sla_params.points_per_interval
    if eligible > intervals:
        remainder = elapsed - (eligible * sla_params.interval_s)
        rec.last_credited_at = until - remainder
    else:
        rec.last_credited_at += intervals * sla_params.interval_s


def update_sla(store: Store, box_id: str, check_id: str, sla_params: SlaParams,
                 is_up: bool, received_at: float,
                 force_down: bool = False,
                 force_down_at: Optional[float] = None) -> SlaStateRecord:
    """Advance hysteresis state and accrue points (engine clock only).
    
    ``force_down`` is the adversary outage floor (§12.1): the engine caused the
    outage and knows it started, so hysteresis cannot hold the box UP while an
    issued directive naming this SLA check is still unrestored."""
    def _apply(rec):
        if rec is None:
            return SlaStateRecord(
                box_id=box_id,
                check_id=check_id,
                state="DOWN" if (force_down or not is_up) else "UP",
                consec_ok=0 if (force_down or not is_up) else 1,
                consec_fail=(
                    max(1, sla_params.hysteresis_fail_n) if force_down
                    else (0 if is_up else 1)
                ),
                last_credited_at=received_at,
                accrued_points=0,
            )

        if force_down:
            if (rec.state == "UP" and force_down_at is not None
                    and force_down_at > rec.last_credited_at):
                _credit_up_window(rec, sla_params, min(force_down_at, received_at))
            rec.state = "DOWN"
            rec.consec_ok = 0
            rec.consec_fail = max(rec.consec_fail, sla_params.hysteresis_fail_n, 1)
            rec.last_credited_at = received_at
            return rec

        if is_up:
            rec.consec_ok += 1
            rec.consec_fail = 0
        else:
            rec.consec_fail += 1
            rec.consec_ok = 0

        if rec.state == "UP" and rec.consec_fail >= sla_params.hysteresis_fail_n:
            rec.state = "DOWN"
        elif rec.state == "DOWN" and rec.consec_ok >= sla_params.hysteresis_ok_n:
            rec.state = "UP"
            rec.last_credited_at = received_at

        if rec.state == "UP" and sla_params.interval_s > 0:
            _credit_up_window(rec, sla_params, received_at)
        elif rec.state == "DOWN":
            rec.last_credited_at = received_at
        return rec

    return store.update_sla_atomic(box_id, check_id, _apply, observed_at=received_at)
