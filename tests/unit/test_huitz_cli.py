"""Unit tests for the huitz CLI surface (agent/cli.py) and the modules it
renders from: agent/answers.py, agent/board.py, agent/snapshot.py,
agent/term.py.

The CLI reads snapshots and renders — it never scores — so these tests
drive it with synthetic snapshot dicts built the same way the agent builds
them (agent.snapshot.build_snapshot over synthetic schema objects).
"""
import io
import json
import os
import sys

import pytest

from agent import answers
from agent import board as board_mod
from agent import cli
from agent import snapshot
from agent import term
from common.schema import (
    Category,
    CheckResult,
    CheckSpec,
    CollectorStatus,
    Evidence,
    ForensicsQuestion,
    Manifest,
    Mode,
    ScoreBreakdown,
    SlaStatus,
)


class _FakeStream(io.StringIO):
    def __init__(self, tty=False):
        super().__init__()
        self._tty = tty

    def isatty(self):
        return self._tty


def _manifest(**overrides):
    forensics_path = overrides.pop("forensics_path", "/tmp/FQ.txt")
    checks = overrides.pop("checks", [
        CheckSpec(id="c1", type="file_regex", category=Category.VULN,
                  host_id="localhost", collect_params={},
                  display_title="SSH root login disabled", display_max_points=10),
        CheckSpec(id="c2", type="file_regex", category=Category.VULN,
                  host_id="localhost", collect_params={},
                  display_title="Guest account removed", display_max_points=10),
        CheckSpec(id="p1", type="permission", category=Category.PENALTY,
                  host_id="localhost", collect_params={},
                  display_title="Firewall still enabled", display_max_points=5),
        CheckSpec(id="f1", type="forensics_answer", category=Category.VULN,
                  host_id="localhost",
                  collect_params={"ordinal": 1, "path": forensics_path},
                  display_title="Which account did the attacker create?",
                  display_max_points=20),
    ])
    base = dict(
        schema_version=1, scenario_name="Test Box", scenario_version=3,
        mode=Mode.HONOR, engine_url=None, hosts=["localhost"],
        theme={"title": "Opochtli Landing", "organization": "Harbor Port Authority",
               "accent": "#0a7ea4"},
        checks=checks,
        forensics=[ForensicsQuestion(
            id="f1", question="Which account did the attacker create?",
            max_points=20)],
    )
    base.update(overrides)
    return Manifest(**base)


def _score(**overrides):
    base = dict(
        scenario_name="Test Box", scenario_version=3, total=30,
        results=[
            CheckResult(check_id="c1", category=Category.VULN, awarded_points=10,
                        passed=True, reason="equals FOUND"),
            CheckResult(check_id="c2", category=Category.VULN, awarded_points=0,
                        passed=False, reason="equals removed expected yes"),
            CheckResult(check_id="p1", category=Category.PENALTY, awarded_points=-5,
                        passed=False, reason="firewall active"),
            CheckResult(check_id="f1", category=Category.VULN, awarded_points=20,
                        passed=True, reason="answer recorded"),
        ],
        sla_status=[], computed_at=1700000000.0,
    )
    base.update(overrides)
    return ScoreBreakdown(**base)


def _honor_snapshot(tmp_path, **kw):
    report = tmp_path / "report.html"
    snap = snapshot.build_snapshot(
        kw.pop("score", _score()), kw.pop("manifest", _manifest()),
        mode="honor", agent_version="test", delta=kw.pop("delta", 0),
        computed_at=1700000000.0,
    )
    snapshot.write(str(report), snap)
    return str(tmp_path / "report.json"), snap


class TestAnswers:
    TEMPLATE = answers.render_template([(1, "Who?"), (2, "What?")])

    def test_set_answer_preserves_everything_else(self):
        new, found = answers.set_answer(self.TEMPLATE, 2, "203.0.113.7")
        assert found
        assert "Answer: 203.0.113.7" in new
        assert "Q1: Who?" in new and "Answer: " + "_" * 44 in new
        assert "Q2: What?" in new

    def test_set_answer_repairs_deleted_answer_line(self):
        stripped = "\n".join(
            l for l in self.TEMPLATE.splitlines() if l.strip() != "Answer:") + "\n"
        new, found = answers.set_answer(stripped, 1, "repaired")
        assert found
        assert new.index("Answer: repaired") < new.index("Q2:")


class TestBoard:
    def test_fixed_and_penalties_and_spoilers(self):
        b = board_mod.build_board(_score(), _manifest())
        assert [v.title for v in b.fixed] == ["SSH root login disabled"]
        assert [p.title for p in b.penalties] == ["Firewall still enabled"]
        assert b.total == 30

    def test_forensics_excluded_from_fixed_and_max(self):
        b = board_mod.build_board(_score(), _manifest())
        assert all("attacker" not in v.title for v in b.fixed)
        assert b.vulns_total == 2
        assert b.max_possible == 20
        assert b.forensics_earned == 1
        assert b.forensics[0].ordinal == 1
        assert b.forensics[0].answers_path == "/tmp/FQ.txt"

    def _forensics_evidence(self, answer, path="/tmp/FQ.txt"):
        return Evidence(
            check_id="f1", check_type="forensics_answer", host_id="localhost",
            status=CollectorStatus.OK, raw={"answer": answer},
            reason=f"answer recorded for Q1 in {path}",
            collected_monotonic=0.0, collected_wall_claim=0.0,
        )


class TestSnapshot:
    def test_ranked_snapshot_is_positive_only(self):
        score = _score(sla_status=[
            __import__("common.schema", fromlist=["SlaStatus"]).SlaStatus(
                check_id="web", state="UP", accrued_points=3)])
        snap = snapshot.build_snapshot(
            score, _manifest(), mode="ranked", agent_version="t", delta=0,
            computed_at=100.0, server_time=500.0, next_checkin_s=60)
        # A failed check must not be in the Desktop-readable snapshot; the
        # passed/penalty rows that derive the board are still there.
        assert [r["check_id"] for r in snap["results"]] == ["c1", "p1", "f1"]
        assert snap["sla_status"][0]["state"] == "UP"
        assert snap["last_confirmed_at"] == 500.0
        # Countdown is anchored to box receipt time, not the engine clock.
        import time as _time
        now = _time.time()
        assert now + 55 <= snap["next_event_at"] <= now + 65

    def test_read_drops_failed_results_from_an_old_snapshot(self, tmp_path):
        snap = snapshot.build_snapshot(
            _score(), _manifest(), mode="ranked", agent_version="t", delta=0,
            computed_at=100.0, server_time=500.0, next_checkin_s=60)
        snap["results"].append({
            "check_id": "c2", "category": "vuln", "awarded_points": 0,
            "passed": False, "reason": "equals removed expected yes",
        })
        report = tmp_path / "report.html"
        snapshot.write(str(report), snap)
        loaded = snapshot.read(snapshot.snapshot_path_for(str(report)))
        assert [r["check_id"] for r in loaded["results"]] == ["c1", "p1", "f1"]

    def test_ranked_snapshot_carries_rank_clock_and_uptime_history(self):
        from common.schema import SlaStatus
        score = _score(sla_status=[
            SlaStatus(check_id="web", state="UP", accrued_points=3,
                      history=["DOWN", "UP", "UP"])])
        snap = snapshot.build_snapshot(
            score, _manifest(), mode="ranked", agent_version="t", delta=0,
            computed_at=100.0, server_time=500.0, next_checkin_s=60,
            rank=2, rank_total=6, run_ends_at=4000.0)
        assert snap["rank"] == 2 and snap["rank_total"] == 6
        assert snap["run_ends_at"] == 4000.0
        assert snap["sla_status"][0]["history"] == ["DOWN", "UP", "UP"]
        snapshot._validate_snapshot(snap, "mem")

    def test_read_keeps_failed_forensics_strips_other_failures(self, tmp_path):
        score = _score(results=[
            CheckResult(check_id="c1", category=Category.VULN,
                        awarded_points=10, passed=True, reason="ok"),
            CheckResult(check_id="f1", category=Category.VULN,
                        awarded_points=0, passed=False,
                        reason="answer 'ghost' is not correct"),
        ], total=10)
        snap = snapshot.build_snapshot(
            score, _manifest(), mode="ranked", agent_version="t", delta=0,
            computed_at=100.0, server_time=500.0, next_checkin_s=60)
        snap["results"].append({
            "check_id": "c2", "category": "vuln", "awarded_points": 0,
            "passed": False, "reason": "equals removed expected yes",
        })
        report = tmp_path / "report.html"
        snapshot.write(str(report), snap)
        loaded = snapshot.read(snapshot.snapshot_path_for(str(report)))
        ids = [r["check_id"] for r in loaded["results"]]
        assert "f1" in ids and "c2" not in ids

    def test_older_snapshot_without_submission_fields_reads(self, tmp_path):
        path, snap = _honor_snapshot(tmp_path)
        for entry in snap["forensics"]:
            entry.pop("submitted", None)
            entry.pop("graded", None)
        snap.pop("forensics_submitted", None)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(snap, f)
        loaded = snapshot.read(path)
        assert all(f.get("submitted") is None for f in loaded["forensics"])

    def test_read_refuses_corrupt_and_newer(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not json")
        with pytest.raises(snapshot.SnapshotError):
            snapshot.read(str(bad))
        future = tmp_path / "future.json"
        future.write_text(json.dumps({"snapshot_version": 999}))
        with pytest.raises(snapshot.SnapshotError, match="v999"):
            snapshot.read(str(future))
        versionless = tmp_path / "v.json"
        versionless.write_text(json.dumps({"total": 1}))
        with pytest.raises(snapshot.SnapshotError):
            snapshot.read(str(versionless))


class TestTerm:
    def test_non_tty_is_plain_without_force(self, monkeypatch):
        for name in ("NO_COLOR", "FORCE_COLOR", "TERM", "COLORTERM"):
            monkeypatch.delenv(name, raising=False)
        assert term.detect_depth(_FakeStream(False), "auto") == term.NONE


class TestRenderScorecard:
    def _render(self, snap, width=80, tty=False, **kw):
        sty = term.Style.detect(_FakeStream(tty), "never")
        return cli.render_scorecard(snap, sty, term.Symbols(True), width, **kw)

    def _wrong_answer_snapshot(self, tmp_path):
        """Snapshot for a graded, rejected forensics answer."""
        forensics_path = tmp_path / "FQ.txt"
        score = _score(results=[
            CheckResult(check_id="c1", category=Category.VULN,
                        awarded_points=10, passed=True, reason="ok"),
            CheckResult(check_id="f1", category=Category.VULN,
                        awarded_points=0, passed=False,
                        reason="answer 'ghost' is not correct"),
        ], total=10)
        evidence = [Evidence(
            check_id="f1", check_type="forensics_answer", host_id="localhost",
            status=CollectorStatus.OK, raw={"answer": "ghost"},
            reason="answer recorded for Q1",
            collected_monotonic=0.0, collected_wall_claim=0.0)]
        snap = snapshot.build_snapshot(
            score, _manifest(forensics_path=str(forensics_path)),
            mode="honor", agent_version="test", delta=0,
            computed_at=1700000000.0, evidence=evidence)
        return snap, forensics_path

    def test_forensics_screen_warns_on_wrong_answer(self, tmp_path):
        snap, forensics_path = self._wrong_answer_snapshot(tmp_path)
        forensics_path.write_text(
            "Q1: Which account did the attacker create?\nAnswer: ghost\n",
            encoding="utf-8")
        sty = term.Style.detect(_FakeStream(), "never")
        out = cli.render_forensics(snap, sty, term.Symbols(True), 100, None)
        assert "✗" in out
        assert "recorded — not correct on the last grade" in out

    def test_submitted_without_result_shows_pending_never_wrong(self, tmp_path):
        snap, _ = self._wrong_answer_snapshot(tmp_path)
        snap["forensics"][0]["graded"] = False
        out = self._render(snap)
        assert "…" in out
        assert "\u2717" not in out
        assert "not correct" not in out
        assert "FORENSICS — 0 of 1 · 1 answered" in out

    def test_narrow_width_does_not_spill(self, tmp_path):
        _, snap = _honor_snapshot(tmp_path)
        out = self._render(snap, width=44)
        for line in out.splitlines():
            assert term.visible_len(line) <= 44


class TestCliCommands:
    def test_score_renders_and_json(self, tmp_path, monkeypatch):
        path, snap = _honor_snapshot(tmp_path)
        out = _FakeStream()
        assert cli.main(["score", "--report", path], outstream=out) == 0
        text = out.getvalue()
        assert "VULNERABILITIES FIXED" in text
        assert "try: huitz watch" in text

        out2 = _FakeStream()
        assert cli.main(["score", "--json", "--report", path],
                        outstream=out2) == 0
        assert json.loads(out2.getvalue()) == snap

    def test_no_snapshot_anywhere_is_a_friendly_error(self, tmp_path, monkeypatch):
        monkeypatch.delenv(cli.ENV_REPORT, raising=False)
        monkeypatch.setattr(cli, "_report_json_from_config",
                            lambda p: str(tmp_path / "nope.json"))
        monkeypatch.setattr(cli, "_desktop_report_paths", lambda: [])
        with pytest.raises(cli.CliError, match="no grade found"):
            cli._load_snapshot(None)

    def test_discovery_precedence(self, tmp_path, monkeypatch):
        env_p, install_p, desktop_p = (tmp_path / n for n in
                                       ("env.json", "install.json", "desktop.json"))
        for p in (env_p, install_p, desktop_p):
            p.write_text(json.dumps({"snapshot_version": 1}))
        monkeypatch.delenv(cli.ENV_REPORT, raising=False)
        monkeypatch.setattr(cli, "_report_json_from_config",
                            lambda p: str(install_p))
        monkeypatch.setattr(cli, "_desktop_report_paths",
                            lambda: [str(desktop_p)])

        found, _ = cli.locate_snapshot()
        assert found == str(install_p)

        monkeypatch.setenv(cli.ENV_REPORT, str(env_p))
        found, _ = cli.locate_snapshot()
        assert found == str(env_p)

        monkeypatch.delenv(cli.ENV_REPORT)
        found, _ = cli.locate_snapshot(str(desktop_p))
        assert found == str(desktop_p)
        found, searched = cli.locate_snapshot(str(tmp_path / "missing.json"))
        assert found is None and searched == [str(tmp_path / "missing.json")]

    def test_forensics_set_clear_and_prompt(self, tmp_path, monkeypatch):
        answers_path = tmp_path / "Forensics-Questions.txt"
        answers_path.write_text(
            answers.render_template([(1, "Who?"), (2, "What?")]),
            encoding="utf-8")
        two_questions = _manifest(
            forensics_path=str(answers_path),
            checks=[
                CheckSpec(id="c1", type="file_regex", category=Category.VULN,
                          host_id="localhost", collect_params={},
                          display_title="SSH root login disabled",
                          display_max_points=10),
                CheckSpec(id="f1", type="forensics_answer", category=Category.VULN,
                          host_id="localhost",
                          collect_params={"ordinal": 1, "path": str(answers_path)},
                          display_title="Who?", display_max_points=20),
                CheckSpec(id="f2", type="forensics_answer", category=Category.VULN,
                          host_id="localhost",
                          collect_params={"ordinal": 2, "path": str(answers_path)},
                          display_title="What?", display_max_points=20),
            ],
            forensics=[
                ForensicsQuestion(id="f1", question="Who?", max_points=20),
                ForensicsQuestion(id="f2", question="What?", max_points=20),
            ],
        )
        snap = snapshot.build_snapshot(
            _score(), two_questions, mode="honor", agent_version="t",
            delta=0, computed_at=100.0)

        out = _FakeStream()
        rc = cli.set_forensics_answer(snap, 2, "203.0.113.7", None,
                                      _FakeStream(), out)
        assert rc == 0
        content = answers_path.read_text(encoding="utf-8")
        assert "Answer: 203.0.113.7" in content
        assert "Q1: Who?" in content
        assert "scores on the next re-grade" in out.getvalue()

        monkeypatch.setattr(term, "is_interactive", lambda s: True)
        out = _FakeStream()
        rc = cli.set_forensics_answer(snap, 1, None, None,
                                      io.StringIO("hal\n"), out)
        assert rc == 0
        assert "Answer: hal" in answers_path.read_text(encoding="utf-8")

        cli.set_forensics_answer(snap, 1, "-", None, _FakeStream(), _FakeStream())
        assert answers.blank_line() in answers_path.read_text(encoding="utf-8")

    def test_forensics_prompt_requires_text_when_not_interactive(self, tmp_path):
        answers_path = tmp_path / "FQ.txt"
        snap = snapshot.build_snapshot(
            _score(), _manifest(forensics_path=str(answers_path)),
            mode="honor", agent_version="t", delta=0, computed_at=100.0)
        with pytest.raises(cli.CliError, match="pass it instead"):
            cli.set_forensics_answer(snap, 1, None, None,
                                     _FakeStream(), _FakeStream())

    def test_watch_once_renders_frame(self, tmp_path):
        path, _ = _honor_snapshot(tmp_path)
        out = _FakeStream()
        assert cli.main(["watch", "--once", "--report", path],
                        outstream=out, instream=_FakeStream()) == 0
        assert "Opochtli Landing" in out.getvalue()


class TestJoinCodeArg:
    """`huitz join [CODE]`: the code may arrive positionally, via --code,
    by tty prompt, or on stdin — exactly one of them actually harms."""

    @staticmethod
    def _capture_join(monkeypatch):
        captured = {}

        def fake_join(config_path, code, start_service=True):
            captured["config_path"] = config_path
            captured["code"] = code
            captured["start_service"] = start_service
            return {"player_name": "bot", "competition_name": "Test Comp"}

        monkeypatch.setattr("agent.join.join", fake_join)
        monkeypatch.setattr(cli, "_install_config_path",
                            lambda: "/tmp/join-test-config.json")
        return captured

    def test_positional_code(self, monkeypatch):
        captured = self._capture_join(monkeypatch)
        out = _FakeStream()
        assert cli.main(["join", "AB2C-XZ9Y"], outstream=out) == 0
        assert captured["code"] == "AB2C-XZ9Y"
        assert "joined: bot" in out.getvalue()

    def test_flag_still_works(self, monkeypatch):
        captured = self._capture_join(monkeypatch)
        cli.main(["join", "--code", "AB2C-XZ9Y"],
                 outstream=_FakeStream(), instream=_FakeStream())
        assert captured["code"] == "AB2C-XZ9Y"

    def test_piped_stdin_still_works(self, monkeypatch):
        captured = self._capture_join(monkeypatch)
        cli.main(["join"], outstream=_FakeStream(),
                 instream=io.StringIO("AB2C-XZ9Y\n"))
        assert captured["code"] == "AB2C-XZ9Y"

    def test_positional_and_flag_conflict(self, monkeypatch):
        self._capture_join(monkeypatch)
        assert cli.main(["join", "AB2C-XZ9Y", "--code", "ZZZZ"],
                        outstream=_FakeStream()) == 2


class TestDispatch:
    def test_config_path_stays_classic(self, monkeypatch, tmp_path):
        import agent.__main__ as agent_main
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(sys, "argv", ["agent.pyz", "not-a-config.json"])
        with pytest.raises(OSError):
            agent_main.main()

    def test_unknown_verb_is_usage(self, monkeypatch):
        import agent.__main__ as agent_main
        monkeypatch.setattr(sys, "argv", ["agent.pyz", "wibble"])
        with pytest.raises(SystemExit) as exc:
            agent_main.main()
        assert exc.value.code == 2


HANDBOOK = """# Factory Handbook

Welcome to the **factory**. Read `RULES.md` first.

## Ground rules

- Keep the **recipe vault** locked.
- See [the portal](https://example.test/portal) for scoring.

1. Fix things
2. Keep them fixed

> Hardening is a habit.

```
sudo huitz score
```
"""


def test_compile_embeds_readme_text_in_manifest(tmp_path):
    import yaml as yaml_mod
    from authoring.compile import compile_scenario
    from common.crypto.signing import keypair

    (tmp_path / "handbook.md").write_text(HANDBOOK, encoding="utf-8")
    scenario = {
        "scenario": {"name": "t", "version": 1, "mode": "honor",
                     "hosts": ["localhost"]},
        "theme": {"title": "T", "accent": "#0a7ea4",
                  "readme": str(tmp_path / "handbook.md")},
        "checks": [{
            "id": "c1", "type": "file_regex", "category": "vuln",
            "display": "D", "max_points": 5,
            "collect": {"path": str(tmp_path / "f.txt"), "extract": "x=(\\w+)"},
            "expect": {"equals": "y", "points": 5},
        }],
    }
    yaml_path = tmp_path / "scenario.yaml"
    yaml_path.write_text(yaml_mod.safe_dump(scenario), encoding="utf-8")
    (tmp_path / "f.txt").write_text("x=y", encoding="utf-8")

    priv, _pub = keypair()
    out = compile_scenario(str(yaml_path), str(tmp_path / "out"), priv)
    manifest = json.loads((tmp_path / "out" / "manifest.signed.json").read_text()
                          .replace('{"_signature"', '{"_signature"'))
    snap_manifest = manifest
    assert snap_manifest["theme"]["readme_text"] == HANDBOOK


class TestReadme:
    def _render(self, text, width=80):
        sty = term.Style(term.NONE)
        return cli.render_readme(text, sty, term.Symbols(True), width)

    def test_readme_works_before_a_ranked_box_joins(self, tmp_path, monkeypatch):
        """A fresh ranked box has no report yet; the login banner still sends
        the player to `huitz readme`, so the handbook must come from the
        installed signed manifest and the hint must point at `huitz join`."""
        import types

        import agent.config as config_mod
        import agent.manifest as manifest_mod

        monkeypatch.setenv("NO_COLOR", "1")
        monkeypatch.delenv(cli.ENV_REPORT, raising=False)
        monkeypatch.setattr(cli, "_report_json_from_config",
                            lambda p: str(tmp_path / "missing.json"))
        monkeypatch.setattr(cli, "_desktop_report_paths", lambda: [])
        monkeypatch.setattr(cli, "_install_config_path",
                            lambda: str(tmp_path / "agent_config.json"))
        config = types.SimpleNamespace(
            mode=Mode.RANKED,
            identity_path=str(tmp_path / "identity.json"),
            manifest_path=str(tmp_path / "manifest.signed.json"),
            authoring_public_key_path=str(tmp_path / "authoring_public_key.b64"),
            allow_unsigned_manifest=False,
        )
        monkeypatch.setattr(config_mod, "load_config", lambda path: config)
        monkeypatch.setattr(
            manifest_mod, "load_manifest",
            lambda *a, **kw: _manifest(theme={
                "title": "X", "readme_text": HANDBOOK, "accent": "#0a7ea4"}))

        out = _FakeStream()
        assert cli.main(["readme"], outstream=out) == 0
        assert "Factory Handbook" in out.getvalue()
        assert "huitz join" in out.getvalue()

        with pytest.raises(cli.CliError, match="huitz join"):
            cli._load_snapshot(None)

    def test_fence_lines_wrap_never_ellipsize(self):
        long_cmd = ("openssl enc -aes-256-cbc -in secret.txt "
                    "-out secret.enc -k password123456")
        out = self._render(f"```\n{long_cmd}\n```\n", width=40)
        assert "…" not in out
        assert "password123456" in out
        for line in out.splitlines():
            assert term.visible_len(line) <= 40


class TestPaging:
    """readme/score page through less on a terminal; pipes never see a pager."""

    def _snapshot_file(self, tmp_path):
        report = tmp_path / "report.html"
        m = _manifest(theme={"title": "X", "readme_text": HANDBOOK})
        snap = snapshot.build_snapshot(_score(), m, mode="honor",
                                       agent_version="t", delta=0,
                                       computed_at=100.0)
        snapshot.write(str(report), snap)
        return str(tmp_path / "report.json")

    def _fake_popen(self, monkeypatch):
        calls = {}

        class FakeProc:
            def __init__(self, argv, **kw):
                calls["argv"] = argv

            def communicate(self, data):
                calls["data"] = data
                return None, None

            def poll(self):
                return 0

        monkeypatch.setattr(cli.subprocess, "Popen", FakeProc)
        return calls

    def test_readme_no_pager_and_raw_print_flat(self, tmp_path, monkeypatch):
        path = self._snapshot_file(tmp_path)

        def boom(*a, **kw):
            raise AssertionError("pager must not spawn")

        monkeypatch.setattr(cli.subprocess, "Popen", boom)
        tty = _FakeStream(tty=True)
        assert cli.main(["readme", "--no-pager", "--report", path],
                        outstream=tty) == 0
        assert "Factory Handbook" in tty.getvalue()
        raw = _FakeStream(tty=True)
        assert cli.main(["readme", "--raw", "--report", path],
                        outstream=raw) == 0
        assert raw.getvalue().startswith("# Factory Handbook")

    def test_score_pages_only_when_taller_than_window(self, tmp_path, monkeypatch):
        path = self._snapshot_file(tmp_path)
        calls = self._fake_popen(monkeypatch)
        monkeypatch.setattr(cli, "_pager_argv", lambda: ["less", "-R"])
        monkeypatch.setattr(cli.agent.term, "detect_height", lambda stream: 5)
        tty = _FakeStream(tty=True)
        assert cli.main(["score", "--report", path], outstream=tty) == 0
        assert "argv" in calls and b"pts" in calls["data"]

        calls.clear()
        monkeypatch.setattr(cli.agent.term, "detect_height", lambda stream: 500)
        tty2 = _FakeStream(tty=True)
        assert cli.main(["score", "--report", path], outstream=tty2) == 0
        assert calls == {}
        assert "pts" in tty2.getvalue()


def test_help_survives_ascii_only_output():
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    env = dict(os.environ, PYTHONIOENCODING="ascii")
    proc = subprocess.run([sys.executable, "-m", "agent", "help"],
                          cwd=root, env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_forged_accent_cannot_inject_an_escape():
    import io
    import agent.cli as cli
    stream = io.StringIO()
    sty = cli._make_style({"--color": "always"}, stream,
                          {"accent": "#\x1b[2J"})
    rendered = sty.color("X", "accent")
    assert "\x1b[2J" not in rendered


def test_snapshot_read_rejects_wrong_field_types(tmp_path):
    from agent import snapshot
    score = _score()
    snap = snapshot.build_snapshot(score, _manifest(), mode="honor",
                                   agent_version="t", delta=0, computed_at=1.0)
    snap["progress_pct"] = "abc"
    path = tmp_path / "report.json"
    path.write_text(__import__("json").dumps(snap))
    with pytest.raises(snapshot.SnapshotError):
        snapshot.read(str(path))


def test_snapshot_read_strips_terminal_escapes(tmp_path):
    import json
    from agent import snapshot
    score = _score()
    snap = snapshot.build_snapshot(score, _manifest(), mode="honor",
                                   agent_version="t", delta=0, computed_at=1.0)
    snap["title"] = "safe\x1b]52;c;evil\x07"
    path = tmp_path / "report.json"
    path.write_text(json.dumps(snap))
    assert "\x1b" not in snapshot.read(str(path))["title"]


def test_per_question_answers_paths_are_honored(tmp_path):
    import agent.cli as cli
    from agent import snapshot
    manifests = _manifest()
    manifests.forensics = []
    snap = snapshot.build_snapshot(_score(), manifests, mode="honor",
                                   agent_version="t", delta=0, computed_at=1.0)
    p1 = str(tmp_path / "a.txt")
    p2 = str(tmp_path / "b.txt")
    snap["forensics"] = [
        {"id": "f1", "ordinal": 1, "question": "q1", "max_points": 5,
         "answered": False, "points": 0, "answers_path": p1},
        {"id": "f2", "ordinal": 2, "question": "q2", "max_points": 5,
         "answered": False, "points": 0, "answers_path": p2},
    ]
    cli.set_forensics_answer(snap, 2, "second answer", None, None, __import__("io").StringIO())
    assert "second answer" in open(p2, encoding="utf-8").read()
    assert not __import__("os").path.exists(p1) or "second answer" not in open(p1, encoding="utf-8").read()


def test_broken_pipe_is_a_clean_exit():
    import agent.cli as cli

    class Broken:
        def write(self, _):
            raise BrokenPipeError()
        def flush(self):
            pass

    assert cli.main(["help"], outstream=Broken()) == 141


def test_answer_text_starting_with_minus_is_not_an_option():
    import io
    import agent.cli as cli
    opts_pos, opts = cli._split_flags(["-5"], set(), set())
    assert opts_pos == ["-5"]
    assert opts == {}


def test_unknown_long_option_is_a_usage_error():
    import agent.cli as cli
    with pytest.raises(cli.UsageError):
        cli._split_flags(["--definitely-not-a-flag"], set(), set())


# A Windows box ships no `huitz` on PATH and its install dir is admin-only, so
# guidance that says "run huitz join" is a dead end there: the player needs the
# Desktop joiner (packaging/huitz-join-win.pyw). These lock the wording to the
# platform it is talking about.


def test_unjoined_windows_readme_points_at_the_icon(monkeypatch, tmp_path):
    import io
    import agent.cli as cli
    monkeypatch.setattr(cli, "_is_windows", lambda: True)
    monkeypatch.setattr(cli, "_ranked_unjoined", lambda: True)
    monkeypatch.setattr(cli, "_installed_handbook",
                        lambda: ("# Objective\n\nHarden the box.\n", None))
    monkeypatch.setattr(cli, "_page", lambda page, out: 0)
    out = io.StringIO()
    assert cli.cmd_readme(["--no-pager"], out) == 0
    assert cli.JOIN_ICON_NAME in out.getvalue()
