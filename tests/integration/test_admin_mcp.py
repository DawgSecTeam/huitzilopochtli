"""Exercise the operator bridge over stdio against a real engine and fake portal."""
import ast
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
from textwrap import dedent
import threading
import time
import urllib.error

import pytest
import yaml

pytest.importorskip("mcp")

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from engine.routes.admin import AdminRoutesMixin
from engine.store import Store
from test_multi_competition import _Portal, _free_port, _http, _scenario_yaml

ROOT = Path(__file__).resolve().parents[2]
TOKEN = "mcp-test-admin"
#: A SIGTERM drains work already in the air before the port is released, so a
#: stop initiated while a portal call is in flight takes up to the drain budget.
#: Pin that budget low for the lab and wait past it rather than racing it.
DRAIN_BUDGET_S = 1
STOP_WAIT_S = 15
EXTERNAL = {"code": "EXT", "name": "external", "available": 1, "total": 1,
            "config": {"template_vm_id": 174, "dispenser": True, "private": True,
                       "template_vm_access_method": "ssh"}}

# Each mutating engine route and fixed operation has a discoverable entry point.
ADMIN_ACTIONS = {
    "competitions": {
        "create": "create_competition", "start": "start_competition",
        "end": "end_competition", "delete": "delete_competition", "rerun": "rerun_competition",
        "open-join": "set_joins", "close-join": "set_joins", "extend": "extend_competition",
        "leaderboard-visibility": "set_leaderboard_visibility",
        "toggle-auto-end": "set_auto_end",
        "toggle-team-networks": "set_separate_team_networks",
        "schedule-end": "set_scheduled_end",
        "pause": "pause_competition", "resume": "resume_competition",
        "warm": "warm_competition",
        "pool": {"pin", "override", "reset_override", "clear"},
    },
    "players": {"recover-seat", "reissue", "retry-claim", "release_box",
                "disqualify", "reinstate", "remove"},
}


@pytest.fixture
def lab(tmp_path):
    class Portal(_Portal):
        pools = [EXTERNAL.copy()]
        vms = []
        destroyed = []
        counter = 0
        ready = threading.Event()
        reject_listings = threading.Event()
        failed_listing = threading.Event()
        provision_seen = threading.Event()
        fail_provision = threading.Event()
        lock = threading.Lock()

        def do_POST(self):
            if self.path == "/api/admin/provision":
                self.provision_seen.set()
                if self.fail_provision.is_set():
                    return self._reply(503, {"detail": "test provisioning failure"})
                if not self.ready.wait(10):
                    return self._reply(503, {"detail": "test readiness timed out"})
                with self.lock:
                    super().do_POST()
                    pool = type(self).pools[-1]
                    vmid = type(self).counter + 1000
                    pool.update(available=1, total=1)
                    type(self).vms.append({"vmid": vmid, "pool_code": pool["code"],
                                          "student_id": f"{pool['name']}-1"})
                    return
            return super().do_POST()

        def do_GET(self):
            if self.path == "/api/admin/pools" and self.reject_listings.is_set():
                self.failed_listing.set()
                return self._reply(503, {"detail": "test portal failure"})
            with self.lock:
                return super().do_GET()

    portal = ThreadingHTTPServer(("127.0.0.1", 0), Portal)
    threading.Thread(target=portal.serve_forever, daemon=True).start()
    db = tmp_path / "engine.db"
    boxes = tmp_path / "boxes"
    for i, name in enumerate(("MultiComp", "Second")):
        box = boxes / str(i)
        box.mkdir(parents=True)
        scenario = yaml.safe_load(_scenario_yaml())
        scenario["scenario"]["name"] = name
        scenario["scenario"]["version"] = 1 - i
        (box / "scenario.yaml").write_text(yaml.safe_dump(scenario))
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    env = {
        **os.environ,
        "HUITZILOPOCHTLI_BIND": "127.0.0.1",
        "HUITZILOPOCHTLI_PORT": str(port),
        "HUITZILOPOCHTLI_DB_PATH": str(db),
        "HUITZILOPOCHTLI_ADMIN_TOKEN": TOKEN,
        "HUITZILOPOCHTLI_BOXES_DIR": str(boxes),
        "HUITZILOPOCHTLI_PUBLIC_URL": base,
        "HUITZILOPOCHTLI_WORKSHOP_URL": f"http://127.0.0.1:{portal.server_port}",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "portal-pw",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "test-workshop-secret",
        "HUITZILOPOCHTLI_SWEEP_INTERVAL_S": "5",
        "HUITZILOPOCHTLI_AUTOWARM": "0",
        "HUITZILOPOCHTLI_DRAIN_TIMEOUT_S": str(DRAIN_BUDGET_S),
    }
    processes = []

    def start_engine():
        proc = subprocess.Popen([sys.executable, "-m", "engine.server"], cwd=ROOT,
                                env=env, stdout=subprocess.DEVNULL)
        processes.append(proc)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                if _http("GET", base + "/health")[0] == 200:
                    return proc
            except urllib.error.URLError:
                time.sleep(0.05)
        pytest.fail("test engine failed to start")

    @asynccontextmanager
    async def connect(*, token=TOKEN, profile="admin"):
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "admin_mcp", "--profile", profile], cwd=ROOT,
            env={**os.environ, "HUITZILOPOCHTLI_ENGINE_URL": base,
                 "HUITZILOPOCHTLI_ADMIN_TOKEN": token},
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session

    try:
        proc = start_engine()
        yield connect, Portal, db, proc, start_engine
    finally:
        Portal.ready.set()
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=STOP_WAIT_S)
        portal.shutdown()
        portal.server_close()


def settings(slug, *names):
    return {"slug": slug, "name": slug, "scenarios": [{"name": name} for name in names]}


async def call(session, tool, **arguments):
    result = await session.call_tool(tool, arguments)
    assert not result.isError, result.content
    assert result.structuredContent is not None
    return result.structuredContent


async def wait_for_operation(session, job, terminal, *, timeout=18):
    deadline = time.monotonic() + timeout
    while True:
        status = await call(session, "get_operation_status", operation_id=job["operation_id"])
        if status["status"] in terminal:
            return status
        assert time.monotonic() < deadline, status
        await asyncio.sleep(0.15)


def route_choices(handler, variable):
    tree = ast.parse(dedent(inspect.getsource(handler)))
    choices = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == variable:
            for comparator in node.comparators:
                entries = comparator.elts if isinstance(comparator, ast.Tuple) else [comparator]
                choices.update(item.value for item in entries
                               if isinstance(item, ast.Constant) and isinstance(item.value, str))
    return choices


def test_admin_catalog_and_controls(lab):
    connect, _, db, _, _ = lab

    async def exercise():
        async with connect(token="invalid") as session:
            result = await session.call_tool("list_competitions", {})
            assert result.isError and "403" in result.content[0].text

        async with connect() as session:
            tools = {tool.name: tool for tool in (await session.list_tools()).tools}
            routes = ADMIN_ACTIONS["competitions"]
            comp_handler = AdminRoutesMixin._handle_admin_competition_action
            assert route_choices(comp_handler, "action") == routes.keys() - {"create"}
            assert route_choices(comp_handler, "mode") == routes["pool"]
            assert set(value for key, value in routes.items() if key != "pool") <= tools.keys()
            assert {"pin_pool", "set_pool_override", "reset_pool_override", "clear_pool_pin",
                    "get_pool_status", "list_portal_pools", "get_warm_status", "get_engine_status",
                    "get_team_network_status", "get_competition_networks",
                    "get_player_box_links", "mint_enrollment_token", "import_scenario",
                    "export_results", "list_audit", "manage_player"} <= tools.keys()
            enum = tools["manage_player"].inputSchema["properties"]["action"]["enum"]
            assert set(enum) == ADMIN_ACTIONS["players"] == route_choices(
                AdminRoutesMixin._handle_admin_player_action, "action")
            assert (await session.call_tool("start_competition", {"competition_id": "../x"})).isError
            assert (await session.call_tool("warm_competition", {"count": 0})).isError
            assert (await call(session, "get_engine_status"))["health"]["ok"]
            scenarios = await call(session, "list_scenarios")
            assert [x["name"] for x in scenarios["scenarios"]] == ["MultiComp", "Second"]
            stale = settings("stale", "MultiComp")
            stale["scenarios"][0]["version"] = 2
            assert (await session.call_tool("create_competition", {"settings": stale})).isError
            comp = await call(session, "create_competition", settings=settings("ops", "MultiComp"))
            ids = {"competition_id": comp["id"]}
            await call(session, "set_auto_end", **ids, enabled=True)
            await call(session, "set_auto_end", **ids, enabled=True)
            await call(session, "set_leaderboard_visibility", **ids, hidden=True)
            detail = await call(session, "get_competition", **ids)
            assert detail["competition"]["auto_end"] and detail["competition"]["leaderboard_hidden"]
            await call(session, "set_leaderboard_visibility", **ids, hidden=False)
            detail = await call(session, "get_competition", **ids)
            assert not detail["competition"]["leaderboard_hidden"]
            assert detail["players"] == []
            assert (await session.call_tool("delete_competition", ids)).isError
            ends_at = (datetime.now() + timedelta(hours=1)).isoformat(timespec="minutes")
            await call(session, "set_scheduled_end", **ids, ends_at=ends_at)
            await call(session, "set_scheduled_end", **ids)
            await call(session, "set_auto_end", **ids, enabled=False)
            await call(session, "set_separate_team_networks", **ids, enabled=True)
            assert (await call(session, "get_competition_networks", **ids))["separate_team_networks"] is True
            assert "ready" in (await call(session, "get_team_network_status"))
            await call(session, "set_separate_team_networks", **ids, enabled=False)
            await call(session, "start_competition", **ids)
            await call(session, "set_joins", **ids, join_open=False)
            await call(session, "set_joins", **ids, join_open=True)
            await call(session, "extend_competition", **ids, minutes=1)
            assert (await call(session, "export_results", **ids))["csv"].startswith("rank,player,")
            token = await call(session, "mint_enrollment_token", scenario_name="MultiComp")
            assert token["token"]
            store = Store(str(db))
            try:
                player = store.create_player(comp["id"], "Test seat", "test seat",
                                             "fixture-code-hash", time.time() + 3600)
                record = store.get_scenario("MultiComp", 1)
            finally:
                store._conn.close()
            records = {key: json.loads(record[f"{key}_json"])
                       for key in ("rubric", "adversary", "services", "pool")}
            assert (await call(session, "import_scenario", record=records))["ok"]
            player_id = player.player_id
            recovery = await call(session, "manage_player", player_id=player_id, action="recover-seat")
            assert recovery["recovery_code"]
            reissue = await call(session, "manage_player", player_id=player_id, action="reissue")
            assert reissue["join_code"]
            assert (await call(session, "get_competition", **ids))["players"][0]["player_id"] == player_id
            links = await call(session, "get_player_box_links", **ids, player_id=player_id)
            assert links["claim_url"] is None
            audit = await call(session, "list_audit", competition=comp["id"])
            assert audit["entries"][0]["action"] == "player_reissue"
            assert audit["entries"][0]["details"] == {}
            ended = await call(session, "end_competition", **ids)
            assert ended["competition"]["status"] == "ended"
            rerun = await call(session, "rerun_competition", **ids)
            assert rerun["competition"]["id"] != comp["id"]
            await call(session, "delete_competition", **ids)
            rerun_id = {"competition_id": rerun["competition"]["id"]}
            await call(session, "pin_pool", **rerun_id, pool_code="EXT")
            await call(session, "clear_pool_pin", **rerun_id)
            pools = await call(session, "get_pool_status", **rerun_id)
            assert pools["entries"][0]["status"] == "unpinned"

        async with connect(profile="workflow") as session:
            names = {tool.name for tool in (await session.list_tools()).tools}
            assert names == {"list_scenarios", "list_competitions", "get_competition",
                             "deploy_competition", "teardown_competition", "get_operation_status"}

    asyncio.run(exercise())


def test_workflows_survive_disconnect_and_isolate_teardown(lab):
    connect, portal, _, _, _ = lab

    async def exercise():
        first = settings("single", "MultiComp")
        async with connect() as session:
            job = await call(session, "deploy_competition", settings=first, warm_count=1)
            assert job["status"] == "pending"
        portal.ready.set()

        async with connect() as session:
            same = await call(session, "deploy_competition", settings=first, warm_count=1)
            assert same["operation_id"] == job["operation_id"]
            conflict = await session.call_tool("deploy_competition", {"settings": first, "warm_count": 2})
            assert conflict.isError and "409" in conflict.content[0].text
            single = await wait_for_operation(session, job, {"succeeded", "failed"})
            assert single["status"] == "succeeded", single
            lineup = settings("multi", "MultiComp", "Second")
            lineup["scenarios"][1]["version"] = 0
            multi_job = await call(session, "deploy_competition", settings=lineup, warm_count=1)
            multi = await wait_for_operation(session, multi_job, {"succeeded", "failed"})
            assert multi["status"] == "succeeded", multi
            status = await call(session, "get_pool_status", competition_id=multi["competition_id"])
            assert len(status["entries"]) == 2
            assert all(entry["available"] == 1 for entry in status["entries"])
            multi_codes = {entry["pool_code"] for entry in status["entries"]}
            ext = await call(session, "create_competition", settings=settings("ext", "MultiComp"))
            ext_id = {"competition_id": ext["id"]}
            assert (await call(session, "list_portal_pools", **ext_id))["portal_pools"]
            override = await call(session, "set_pool_override", **ext_id, settings={
                "template_vm_id": 174, "vm_count": 0,
                "template_vm_password": "replacement-fixture-password",
            })
            assert "template_vm_password" not in override["spec"]
            assert override["spec"]["vm_count"] == 0
            await call(session, "reset_pool_override", **ext_id)
            await call(session, "pin_pool", **ext_id, pool_code="EXT")
            await call(session, "start_competition", competition_id=ext["id"])
            external = await call(session, "teardown_competition", competition_id=ext["id"])
            portal.reject_listings.set()
            stop = await call(session, "teardown_competition", competition_id=single["competition_id"])
            assert stop["status"] == "pending"
            current = await call(session, "get_operation_status", operation_id=stop["operation_id"])
            assert current["step"] == "cleanup"
            assert await asyncio.to_thread(portal.failed_listing.wait, 8)
            portal.reject_listings.clear()
            assert (await wait_for_operation(session, stop, {"succeeded"}))["step"] == "cleaned"
            await wait_for_operation(session, external, {"succeeded"})
            codes = {pool["code"] for pool in portal.pools}
            assert codes == {"EXT", *multi_codes}
            detail = await call(session, "get_competition", competition_id=multi["competition_id"])
            assert detail["competition"]["status"] == "live"

    asyncio.run(exercise())


def test_deployment_failure_and_engine_restart(lab):
    connect, portal, _, proc, start_engine = lab

    async def exercise():
        async with connect() as session:
            portal.fail_provision.set()
            job = await call(session, "deploy_competition",
                             settings=settings("failure", "MultiComp"), warm_count=1)
            failed = await wait_for_operation(session, job, {"failed"})
            detail = await call(session, "get_competition", competition_id=failed["competition_id"])
            assert detail["competition"]["status"] == "draft"
            portal.fail_provision.clear()
            portal.provision_seen.clear()
            pending = await call(session, "deploy_competition",
                                 settings=settings("restart", "Second"), warm_count=1)
            assert await asyncio.to_thread(portal.provision_seen.wait, 5)
            proc.terminate()
            await asyncio.to_thread(proc.wait, STOP_WAIT_S)
            portal.ready.set()
            await asyncio.to_thread(start_engine)
            status = await call(session, "get_operation_status", operation_id=pending["operation_id"])
            assert status["status"] == "failed" and "restarted" in status["error"]
            detail = await call(session, "get_competition", competition_id=pending["competition_id"])
            assert detail["competition"]["status"] == "draft"

    asyncio.run(exercise())
