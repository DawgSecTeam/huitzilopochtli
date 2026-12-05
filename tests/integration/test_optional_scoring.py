"""Optional scoring from scenario YAML through the ranked check-in and reports."""
import base64
import dataclasses
import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from agent import cli, reporter, snapshot, term
from authoring.compile import compile_scenario
from boxbuilder.lint import lint_box
from boxbuilder.spec import BoxSpec
from common import canon
from common.crypto import signing
from common.schema import Bundle, CollectorStatus, Evidence, Manifest, Mode
from common.version import AGENT_VERSION
from debrief.digest import build_digest
from engine import checkin, competition, scenario, web
from engine.store import Store


_SCORING = {
    "checks": [{"id": "banner", "type": "file_regex", "category": "vuln",
                "display": "Banner", "max_points": 5,
                "collect": {"path": "/etc/motd", "extract": "(ready)"},
                "expect": {"equals": "ready", "points": 5}}],
    "services": [{"id": "web", "display": "Public web", "type": "tcp_port",
                  "collect": {"host": "127.0.0.1", "port": 8080},
                  "expect": {"equals": True, "field": "open"},
                  "interval_s": 10, "points_per_interval": 3}],
    "forensics": [{"id": "fq-color", "question": "What color is the label?",
                   "points": 7, "answer": "Blue"}],
}


@pytest.mark.parametrize(("sections", "components", "expected_points"), [
    ((), [], (0, 0, 0)),
    (("checks",), ["hardening"], (5, 0, 0)),
    (("services",), ["services"], (0, 3, 0)),
    (("forensics",), ["forensics"], (0, 0, 7)),
    (("services", "forensics"), ["forensics", "services"], (0, 3, 7)),
    (("checks", "services", "forensics"), ["forensics", "hardening", "services"], (5, 3, 7)),
])
def test_ranked_optional_scoring(tmp_path, monkeypatch, sections, components, expected_points):
    boxes = tmp_path / "boxes"
    box = boxes / "optional"
    box.mkdir(parents=True)
    config = {
        "scenario": {"name": "Optional", "version": 1, "mode": "ranked",
                     "hosts": ["localhost"], "engine_url": "http://127.0.0.1:8080"},
        **{key: _SCORING[key] for key in sections},
    }
    has_services = "services" in sections
    if has_services:
        config["scenario"]["mode"] = "honor"
        config["ranked"] = {"engine_url": config["scenario"].pop("engine_url"),
                            "services": config.pop("services")}
    source = box / "scenario.yaml"
    source.write_text(yaml.safe_dump(config), encoding="utf-8")
    spec = BoxSpec(str(source), "", scenario=config, mode_override="ranked",
                   nakon_config={"machines": [{"name": "Demo", "os": "linux"}]})
    lint = lint_box(spec)
    assert lint["ok"], lint["errors"]

    private, public = signing.keypair()
    outputs = compile_scenario(str(source), str(tmp_path / "build"), private, mode="ranked")
    manifest = Manifest.from_dict(json.loads(Path(outputs["manifest"]).read_text(encoding="utf-8")))
    assert "rubric" not in outputs

    monkeypatch.setattr(scenario, "boxes_dir", lambda: str(boxes))
    db = tmp_path / "engine.db"
    store = Store(str(db))
    assert scenario.sync_box_scenarios(store) == []
    comp = competition.create_competition(
        store, slug="demo", name="Demo", scenario_name="Optional",
        scenario_version=1, max_players=5, duration_s=60)
    assert store.start_competition(comp.id)
    comp = store.get_competition(comp.id)
    data = competition.leaderboard_payload(store, comp)
    assert data["competition"]["scoring"] == components
    assert ("Services up" in web.competition_page(data)) == has_services

    now = time.time()
    player = store.create_player(comp.id, "Team", "team", "demo", now + 60)
    store.create_box("demo-box", base64.b64encode(public).decode(), "Optional",
                     scenario_version=1, competition_id=comp.id, player_id=player.player_id)
    store.update_player(player.player_id, box_id="demo-box", status="running",
                        started_at=now, ends_at=now + 60)
    player = store.get_player(player.player_id)

    facts = {"file_regex": {"matched": "ready"}, "tcp_port": {"open": True},
             "forensics_answer": {"answer": "Blue"}}
    evidence = [Evidence(c.id, c.type, c.host_id, CollectorStatus.OK,
                         facts[c.type], "", 0, 0) for c in manifest.checks]
    bundle = Bundle("demo-box", 1, "boot", AGENT_VERSION, "Optional", 1, evidence, 0)
    for seq, elapsed in enumerate((0, 10) if has_services else (0,), start=1):
        received_at = now + elapsed
        monkeypatch.setattr(checkin, "time", SimpleNamespace(time=lambda: received_at))
        bundle.seq = seq
        sig = signing.sign(private, canon.canonicalize(dataclasses.asdict(bundle)))
        reply = checkin.handle_checkin(store, bundle, sig)

    board = competition.leaderboard_payload(store, comp, now=received_at)
    row = board["leaderboard"][0]
    assert (row["hardening_points"], row["service_points"],
            row["forensics_points"]) == expected_points
    assert row["total"] == reply.score.total == sum(expected_points)
    assert row["remaining_s"] > 0
    assert bool(row["services"]) == has_services

    html = reporter.render_report(reply.score, Mode.RANKED, received_at, manifest=manifest)
    snap = snapshot.build_snapshot(
        reply.score, manifest, mode="ranked", agent_version=AGENT_VERSION,
        delta=0, computed_at=received_at, server_time=received_at)
    frame = cli.render_scorecard(snap, term.Style(term.NONE), term.Symbols(False), 100)
    dashboard = web.home_competition_page(comp, player, row, [row], scoring=components)
    roster = web.admin_competition_page(comp, board, [player], "csrf", tab="teams")
    assert ("Vulnerabilities Fixed" in html) == ("checks" in sections)
    assert ("VULNERABILITIES FIXED" in frame) == ("checks" in sections)
    assert ("What color is the label?" in html) == ("forensics" in sections)
    assert ("hardening " in dashboard) == ("checks" in sections)
    assert ("SLA STATUS" in frame) == has_services
    assert ("Scored service uptime" in html) == has_services
    assert ("Service uptime" in dashboard) == has_services
    assert ("Services up" in roster) == has_services
    assert ('class="svcs-cell"' in web.display_page(board)) == has_services
    assert ('role="tablist"' in html) == (
        has_services and ("checks" in sections or "forensics" in sections))

    digest = build_digest(db)[0]
    assert digest["team"]["score"]["scoring"] == components
