"""Focused regressions for canonical agent persistence and lifecycle audits."""
import base64
import dataclasses
import http.client
import json
import sqlite3
import threading
import time
from contextlib import contextmanager

import pytest

from common import canon
from common.schema import Bundle, Rubric, SCHEMA_VERSION
from common.version import AGENT_VERSION
from engine import competition
from engine import server as server_mod
from engine import verify_gate
from engine.store import Store


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "engine.sqlite3"))


@contextmanager
def _running_server(store):
    server_mod.Handler.store = store
    server_mod.Handler.admin_token = "adm"
    server_mod.Handler.server_secret = b"s"
    httpd = server_mod._EngineHTTPServer(
        ("127.0.0.1", 0), server_mod.Handler, max_conns=8)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def request(method, path, body=b"", headers=None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", httpd.server_address[1], timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, json.loads(response.read().decode("utf-8"))
        finally:
            conn.close()

    try:
        yield request
    finally:
        httpd.shutdown()
        httpd.server_close()


def _rubric_json():
    rubric = Rubric(
        schema_version=SCHEMA_VERSION, scenario_name="sc", scenario_version=1,
        entries=[],
    )
    return json.dumps(dataclasses.asdict(rubric))


def _enroll_body(token, box_id):
    return {
        "enrollment_token": token,
        "box_id": box_id,
        "public_key": base64.b64encode(b"k" * 32).decode("ascii"),
        "agent_version": AGENT_VERSION,
        "scenario_name": "sc",
        "scenario_version": 1,
    }


def _checkin_body(box_id):
    return dataclasses.asdict(Bundle(
        box_id=box_id, seq=1, boot_id="boot-e\u0301",
        agent_version=AGENT_VERSION, scenario_name="sc", scenario_version=1,
        evidence=[], created_wall_claim=0.0, schema_version=SCHEMA_VERSION,
    ))


def _json_bytes(body):
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _audit_rows(store, action):
    return store._conn.execute(
        "SELECT actor, competition_id, player_id, details_json, remote_addr "
        "FROM audit_log WHERE action = ? ORDER BY id", (action,),
    ).fetchall()


def test_http_admin_token_issue_audit_success_and_failure(store):
    with _running_server(store) as request:
        status, payload = request(
            "POST", "/admin/tokens", _json_bytes({"scenario_name": "sc", "ttl_s": 60}),
            {"X-HUITZILOPOCHTLI-Admin-Token": "adm"},
        )
        assert status == 200
        rows = _audit_rows(store, "token_issue")
        assert len(rows) == 1
        actor, _competition_id, _player_id, details_json, remote_addr = rows[0]
        details = json.loads(details_json)
        assert actor == "token"
        assert remote_addr == "127.0.0.1"
        assert details["scenario_name"] == "sc"
        assert details["ttl_s"] == 60
        assert details["token_id_hash"] != payload["token"]
        assert len(details["token_id_hash"]) == 64

        status, _ = request(
            "POST", "/admin/tokens", _json_bytes({"scenario_name": "sc", "ttl_s": 0}),
            {"X-HUITZILOPOCHTLI-Admin-Token": "adm"},
        )
        assert status == 400
        assert len(_audit_rows(store, "token_issue")) == 1


def test_http_enroll_checkin_audits_and_canonical_signature_persistence(
        store, monkeypatch):
    # NFC-equivalent input must resolve the canonical token and box before any
    # validation, token lookup, signature verification, or storage operation.
    monkeypatch.setattr(verify_gate, "verify", lambda *_args: True)
    store.create_token("tok-\u00e9", "sc", time.time() + 60)
    store.save_scenario("sc", 1, _rubric_json(), "{}")
    canonical_box = "box-\u00e9"
    raw_box = "box-e\u0301"
    raw_token = "tok-e\u0301"
    sig = b"signature"
    headers = {
        "X-HUITZILOPOCHTLI-Sig": base64.b64encode(sig).decode("ascii"),
        "X-HUITZILOPOCHTLI-Box": canonical_box,
    }

    with _running_server(store) as request:
        status, payload = request(
            "POST", "/enroll", _json_bytes(_enroll_body(raw_token, raw_box)), headers)
        assert status == 200, payload
        assert payload["box_id"] == canonical_box
        stored_box = store._conn.execute(
            "SELECT box_id FROM boxes").fetchone()
        assert stored_box["box_id"] == canonical_box

        checkin_body = _checkin_body(raw_box)
        status, payload = request(
            "POST", "/checkin", _json_bytes(checkin_body), headers)
        assert status == 200, payload

        enroll_rows = _audit_rows(store, "enroll")
        checkin_rows = _audit_rows(store, "checkin")
        assert len(enroll_rows) == len(checkin_rows) == 1
        for _actor, _competition_id, _player_id, details_json, remote_addr in (
                enroll_rows[0], checkin_rows[0]):
            assert _actor == "system"
            assert remote_addr == "127.0.0.1"
            assert json.loads(details_json)["box_id"] == canonical_box
        enroll_details = json.loads(enroll_rows[0][3])
        assert "rubric" not in enroll_details
        assert len(enroll_details["token_id_hash"]) == 64

        row = store._conn.execute(
            "SELECT bundle_json, sig FROM checkins WHERE box_id = ?",
            (canonical_box,),
        ).fetchone()
        canonical = canon.canonicalize(checkin_body).decode("utf-8")
        assert row["bundle_json"] == canonical
        assert row["sig"] == sig

        # Rejected requests must not leave partial sequence, check-in, or audit
        # writes behind. The replay reaches the existing transaction guards.
        status, _ = request(
            "POST", "/checkin", _json_bytes(checkin_body), headers)
        assert status == 409
        status, _ = request(
            "POST", "/enroll",
            _json_bytes(_enroll_body("unknown", "box-new")), headers)
        assert status == 400
        assert store._conn.execute(
            "SELECT COUNT(*) FROM checkins").fetchone()[0] == 1
        assert len(_audit_rows(store, "enroll")) == 1
        assert len(_audit_rows(store, "checkin")) == 1


def test_http_join_audits_include_attribution_and_remote_addr(store, monkeypatch):
    monkeypatch.setattr(verify_gate, "verify", lambda *_args: True)
    comp = store.create_competition(
        "join-demo", "Join Demo", "sc", 1, 2, 3600,
        status="live", join_open=True,
    )
    player, code, error = competition.create_player_with_code(
        store, comp, "Ada", b"s")
    assert error is None
    body = {
        "join_code": code,
        "box_id": "box-join",
        "public_key": base64.b64encode(b"k" * 32).decode("ascii"),
        "agent_version": AGENT_VERSION,
        "scenario_name": "sc",
        "scenario_version": 1,
    }
    headers = {
        "X-HUITZILOPOCHTLI-Sig": base64.b64encode(b"signature").decode("ascii"),
        "X-HUITZILOPOCHTLI-Box": "box-join",
    }

    with _running_server(store) as request:
        status, payload = request("POST", "/join", _json_bytes(body), headers)
        assert status == 200, payload

    join_rows = _audit_rows(store, "join")
    box_join_rows = _audit_rows(store, "box_join")
    assert len(join_rows) == len(box_join_rows) == 1
    for actor, competition_id, player_id, _details, remote_addr in (
            join_rows[0], box_join_rows[0]):
        assert actor == "system"
        assert competition_id == comp.id
        assert player_id == player.player_id
        assert remote_addr == "127.0.0.1"


def test_audit_log_is_append_only_and_competition_filterable(store):
    store.add_audit("actor-a", "first", competition_id="competition-a")
    store.add_audit("actor-b", "second", competition_id="competition-b")

    rows = store.list_audit(competition_id="competition-a")
    assert [row.action for row in rows] == ["first"]

    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._conn.execute("UPDATE audit_log SET actor = 'tampered'")
    store._conn.rollback()
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._conn.execute("DELETE FROM audit_log")
    store._conn.rollback()

    assert [row.actor for row in store.list_audit()] == ["actor-b", "actor-a"]


def test_nested_atomic_add_audit_uses_the_outer_transaction(store):
    # A caught inner exception does not create a savepoint for generic atomic()
    # blocks.  The outer transaction still owns the commit, including the inner
    # audit write; an exception escaping the outer block rolls everything back.
    with store.atomic():
        store.add_audit("admin", "outer-before")
        try:
            with store.atomic():
                store.add_audit("admin", "inner-caught")
                raise ValueError("caught by outer caller")
        except ValueError:
            pass
        store.add_audit("admin", "outer-after")

    actions = {row.action for row in store.list_audit()}
    assert {"outer-before", "inner-caught", "outer-after"} <= actions

    with pytest.raises(RuntimeError):
        with store.atomic():
            store.add_audit("admin", "outer-rollback")
            with store.atomic():
                store.add_audit("admin", "inner-rollback")
            raise RuntimeError("outer failure")

    actions = {row.action for row in store.list_audit()}
    assert "outer-rollback" not in actions
    assert "inner-rollback" not in actions
