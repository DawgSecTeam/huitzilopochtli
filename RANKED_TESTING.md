# Ranked-mode test matrix

What covers the ranked surface, how to run each tier, and what is still open.
This is a coverage map, not a changelog: for counts, run
`pytest --collect-only -q`. Hands-on local runs are in `TESTING_GUIDE.md`; tier
mechanics (fixtures, env) are in `tests/README.md`.

## Tiers

| Tier | Command | Needs | Runtime |
|---|---|---|---|
| Unit | `pytest tests/unit` | `requirements-dev.txt`; some cases use loopback sockets | up to a couple of minutes |
| Integration | `pytest tests/integration` | loopback sockets; `requirements-mcp.txt` for optional Admin MCP tests | a few minutes |
| Default | `pytest` | as above (Proxmox deselected) | a few minutes |
| Proxmox | `pytest -m proxmox` | `tests/proxmox/.env` + a reachable Proxmox host | tens of minutes |

`pytest.ini` deselects the `proxmox` marker by default; the Proxmox conftest
auto-skips that tier (with a reason) when its `.env` is absent. Single suites:

```bash
pytest tests/integration/test_ranked_loopback.py -q
pytest tests/integration -q -k "competition or claims"
pytest tests/unit/test_authoring_validate.py -q
```

**Runtime is crypto, not a hang.** Every check-in costs a client-side Ed25519
sign and a server-side verify of the vendored pure-Python reference
implementation. On an idle machine a sign/verify is well under a second, but a
suite that runs dozens of round-trips legitimately takes a couple of minutes,
and a loaded host makes each one slower. `tests/integration/test_ranked_loopback.py`
alone is ~70s for three tests, and the whole default suite can take several
minutes on a busy host. Do not "fix" a slow ranked suite by shortening
timeouts; check whether it is simply signing. One unit test (`test_forensics_template_as_root…`)
skips unless the suite runs as root.

## Coverage matrix

| Area | Suites | What is pinned |
|---|---|---|
| Scenario model / build targets | `test_scenario_modes.py`, `test_boxes_contract.py`, `test_authoring_validate.py`, `test_boxbuilder_spec.py`, `test_engine_pool_config.py` | One `scenario.yaml`, two targets; an honor build never sees `ranked:` content; `mode` defaults and `--mode` overrides; `engine_url` resolution order; `${VAR}` pool expansion and its unset-variable error; pool validation (honor rejection, required keys, bad values); per-box `pools.yaml` override; `box.yaml` carries no host/password/mode |
| Handbook spoiler lint | `test_authoring_readme_lint.py` | Forensics answers in `theme.readme` block the compile; solution copy-paste, mutation commands, and planted paths warn; every in-repo box is lint-clean |
| Services and SLA authoring | `test_services_compile.py`, `test_tcp_port_check.py` | `svc_` ids and rubric SLA entries, service-id collisions, `http_uptime`/`tcp_port` evidence |
| Enrollment and identity | `test_ranked_loopback.py`, `test_ranked_protocol_errors.py` | First-boot enroll, restart without re-enroll, token single-use/expiry/scenario mismatch, duplicate box, bad signature, Box-header tripwire |
| Check-in, seq, and queue | `test_ranked_loopback.py`, `test_ranked_protocol_errors.py`, `test_transport_and_collector.py`, `test_checkin_forensics_redaction.py` | Monotonic seq, replay → 409 with `last_seq`, hard-kill-mid-check-in recovery, offline queue flush in order, dead-lettering; live runs hide per-question forensics results, finished runs show them |
| Wire hardening | `test_ranked_protocol_errors.py`, `test_review_hardening.py` | Check order (box → schema → signature → scenario → seq); typed/range-bounded/nesting-capped bundles; answer-key redaction on raw bodies |
| Admin API authorization | `test_admin_endpoints.py`, `test_review_hardening.py` | Missing, wrong, and non-ASCII tokens; disabled admin endpoints; invalid token TTLs |
| Scoring and rubric | `test_evaluator.py`, `test_sla.py`, `test_rubric_codec.py`, `test_store.py`, `test_canon.py`, `test_schema.py` | Point-in-time evaluation, category sums, outage-cap drain, per-version rubrics, deterministic tie-breaks, receipt clock |
| Adversary | `test_adversary_actions.py`, `test_adversary_oracle.py`, `test_ranked_adversary.py` | Closed action vocabulary, per-event deterministic seeding, in-window fire, at-most-once across resends/restarts, SLA outage floor |
| Engine resilience | `test_ranked_resilience.py`, `test_engine_reload.py`, `test_server_drain.py`, `test_ranked_loopback.py` | Scores/seq/T0 survive restart; verify-gate 503 backpressure and retry convergence; token-enroll race has exactly one winner |
| Engine reload over a live field | `test_engine_reload.py`, `test_server_drain.py` | SIGTERM drains instead of killing (exit 0, not a signal death): a live competition's players, claims, pool pins, clocks and scores are byte-identical across a restart and **the portal is never asked to destroy anything**; a claim still inside the portal call lands (the request has already answered, so connection slots alone would miss it); a due scheduled end fires on the first tick after start rather than after a whole interval; the drain waits on portal work, times out honestly, and reports it; an open SSE page cannot hold the drain hostage |
| Multiple live competitions | `test_multi_competition.py`, `test_claims.py`, `test_competition.py`, `test_admin_scenarios.py`, `test_store.py` | Two to N competitions live at once: independent boards and pools, per-competition provisioning locks, warm-job cap/queue, sweeper failure isolation and auto-end, teardown that never touches a sibling slug's clones, join-code uniqueness across competitions, a live-pinned version surviving a bump, and `/leaderboard` ambiguity |
| Competition domain | `test_competition.py` | Join/run clock/max players/expiry, one live slot per player, leave forfeit, ended-only delete, active-name block, removed-name reuse, service rows, shared rank for equal totals |
| Claims and pools | `test_claims.py` | Per-competition `ensure_pool` (provision/reuse/template mismatch/409/recovery/missing block), prebind-disabled fallback, ticket polling, backoff, code rotation, cleanup own vs legacy pool, missing-config clone sweep, delete-404 success, pin retention while a destroy is pending, codes never exposed; multi-entry pre-deploy warms **every** lineup pool under its own name, and a legacy-named pool (pre-fix warm) is still recognised and torn down rather than orphaned |
| Competition HTTP/UI | `test_competition_http.py`, `test_competition_admin_ui.py`, `test_web_pages.py`, `test_admin_scenarios.py` | Public join → signed `/join` → check-in → leaderboard → admin End over real HTTP; Basic login + CSRF; page polling/theme/gating; boxes-only scenario picker (engine parses boxes/*/scenario.yaml; versions never rendered, non-current refused) |
| Reports and CLI | `test_reporter.py`, `test_huitz_cli.py`, `test_join_start.py`, `test_win_join_launcher.py` | Hardening/service split, event clock + position, 10-tick service strip, `huitz join` starts the unit on POSIX and Windows, and the Windows desktop joiner: UAC-then-prompt flow, code normalization identical to the engine's, delegation to `agent.join` (never a second implementation), the no-tkinter and declined-consent fallbacks |
| Deploy pre-flight | `test_deploy_guard.py`, `test_engine_reload.py::test_install_script_restarts_an_active_unit` | A live competition never refuses a deploy (there is nothing left to refuse); the live list is reported, an engine without drain support is warned about, malformed health reads as idle; `install.sh` restarts an active unit rather than `enable --now` and waits for a newer `started_at` |
| Packaging | `test_zipapp.py` | The built `.pyz` ranked against a local engine; source-tree/zipapp equivalence |
| Boxbuilder | `tests/integration/boxbuilder/`, `tests/unit/test_boxbuilder_*.py` | compile/plant/install/package, competition mode (no token, agent unit left stopped), mode flags, no deployment facts in specs, engine client, the Windows install's joiner placement + `verify`'s `join.launcher` gate |
| Live VMs | `tests/proxmox/*` | Honor distribution, every check type on Ubuntu/Fedora, Windows checks + install, ranked across two real machines — see `tests/README.md` |
| Live range campaign (manual) | — | Eight scenarios on one cluster, concurrent competitions, join storm, forensics answer scoring (wrong/blank/correct), disqualify + VM release, close-join, code reissue revocation, mid-run engine restarts, Windows break/fix score movement |

## Harness facts that change how you debug

- **Real processes, real sockets.** Integration tests start
  `python3 -m engine.server` and `python3 -m agent` subprocesses on
  `127.0.0.1` with real sqlite files and real signing; nothing is mocked.
  Engine fixtures are module-scoped, and seqs come from one monotonic counter
  because the engine rejects `seq <= last_seq` even for a request designed to
  fail later.
- **Boxbuilder integration uses fake providers.** `tests/integration/boxbuilder/`
  drives the pipeline against an in-process fake handle, so it needs no VM and
  no network; live SSH behaviour is only covered by the Proxmox tier.
- **Proxmox clones need a fresh machine-id.** Two clones sharing an
  `/etc/machine-id` DHCP-collide, so the helper regenerates it per clone.
  Two-machine ranked runs also need `HUITZILOPOCHTLI_BIND=0.0.0.0` on the
  engine VM.
- **Guest-agent vs SSH.** Most Proxmox tests push files with the QEMU guest
  agent; Fedora's agent is SELinux-confined (no outbound `connect()`, no
  `/opt` writes) and Windows needs a real Python, so those paths use SSH.
  Guest-agent `file-write` caps a payload at 60 KB and has no append, so large
  pushes are chunked.
- **Nothing is committed with a count.** Coverage is defined by collected
  tests, not by a number in a doc; `pytest --collect-only -q` is the source of
  truth.

## Known defects and open decisions

These describe the code as it stands; each maps to current behavior.

1. **Scored services are self-reported.** A root player can forge
   `http_uptime`/`tcp_port` evidence. The competition UI says so, and the
   ceiling is documented in `RANKED_COMPETITION.md` §1 and `architecture.md`
   §3; engine-side probing is a product decision, not a bug fix.
2. **Idle connections hold `MAX_CONNS` slots for 30s.** `Handler.timeout` is
   hardcoded, not env-tunable. Bounded under the friendly-leaderboard threat
   model; worth a knob if ranked is ever exposed to hostile networks. They do
   *not* hold a reload: the drain counts a request being dispatched, not an
   open socket (see `AGENTS.md`, and `DispatchCounted` in `engine/server.py`),
   so a field behind an edge with idle origin connections still restarts in
   well under its budget.
3. **Chunked request bodies read as empty** and become a generic 400. Not
   smuggle-able (HTTP/1.0-style, connection closed per response) and the agent
   never sends chunked bodies, but the error is unhelpful.
4. **A root player can burn their own seq space.** Wire ints are bounded to
   `0..2^63-1`; jumping to the top makes every later check-in a 400.
   Self-inflicted only — it cannot touch another box.
5. **The player cookie is an unsigned bearer of the player id.** It is
   HttpOnly, SameSite, and random, but not signed; a leaked cookie can read
   `/c/<slug>/me` (not the admin console). Add an HMAC if the engine ever goes
   multi-tenant.
6. **No score-preserving box replacement.** Reissue, disqualify, and removal
   exist; replacing a bound box does not migrate its score or SLA state.
7. **Mid-run standings are not comparable.** Clocks start per player, so the
   board is a live status view; final standings are meaningful only at End.
8. **Agent TLS uses the system trust store.** The engine can serve TLS
   (`$HUITZILOPOCHTLI_TLS_CERT`/`$HUITZILOPOCHTLI_TLS_KEY`), but the agent calls
   `ssl.create_default_context()`, so a self-signed engine cert fails
   verification. A CA or pinning decision is still open, and no deployment doc
   commits to one.
9. **Admin pages are not rate-limited.** Only `/enroll`, `/join`, `/checkin`,
   and the public claim endpoint are. Fine on a trusted LAN.
10. **`scores` is keyed by `box_id` alone**, so one scenario per box. A box
    that needs two rubrics needs a schema change.
11. **No long-duration or scale soak.** Live runs have covered small fields for
    minutes to a couple of hours; nothing pins dozens of boxes for hours. The
    2026-11-29 run (two concurrent competitions, 11 boxes, one Linux+Windows
    lineup, a 4-vCPU engine) kept the engine I/O-bound: check-in verification
    occasionally exceeded the agent's old 10 s timeout, so boxes queued
    bundles and scores lagged minutes behind (the timeout is now 30 s); page
    renders under load took several seconds. Size the engine VM and treat
    `HUITZILOPOCHTLI_MAX_VERIFY` as the tuning knob for bigger fields.

## General-use contracts pinned by `tests/integration/test_ranked_general_use_gaps.py`

- **The picker survives an unresolvable `ranked.pool`.** A box whose `${...}`
  placeholders cannot expand is listed, disabled, with the reason stated;
  `GET`/`POST /admin/competitions/new` renders for every box in the folder
  regardless.
- **A pool-block failure says so.** Creating a competition on such a scenario
  answers 400 naming the pool expansion failure, never "scenario 'X' is not
  in the engine's box folder".
- **`start` on a non-draft competition answers 409** with the reason and
  audits `competition_start_refused`; the competition's status is untouched.
  `close-join`/`open-join` refuse the same way when the run is not live.
- **`/api/public/me` 404s for a removed player.** The tombstone row exists to
  free the display name; it is not a session.
- **The CSV export reads.** `started_at`/`ends_at`/`last_checkin` are
  ISO-8601 local, and a display name starting with `=`, `+`, `-` or `@` is
  apostrophe-neutralised so the results file cannot execute a formula when an
  operator opens it.
- **`open-join` is the counterpart of `close-join`** (verb plus a "Reopen
  joins" button), so closing joins by mistake is reversible.

## Audit surface (pinned by `tests/integration/test_admin_audit_page.py`)

- **`/admin/audit` renders the audit trail** from `store.list_audit()`,
  linked from the admin console and gated by the same session cookie (or
  `X-HUITZILOPOCHTLI-Admin-Token` header path) as its sibling pages, newest
  first -- engine-local time, actor and the address the call came from,
  action, the competition and player it touched, and the logged detail.
  `?competition=<slug or id>` and `?limit=<n>` are query strings, so a
  filtered view is a URL. Columns are exactly what `audit_log` stores; the
  one gap against an ideal trail is that a row records ids, so a competition
  removed since shows its bare id rather than a name.

## Backlog for the next ranked round

1. **Type-aware authoring validation.** A per-check-type evidence schema
   (`file_regex` → `{matched: str}`, `http_uptime` → `{status: int}`,
   `permission` → `{exists: bool}`…) would catch the YAML boolean trap and an
   `expect` field that never matches at author time instead of at scoring time.
2. **TLS trust story.** Pick CA vs pinning, document it, and make the agent
   honour it; add a deploy recipe to `engine/deploy/README.md`.
3. **Scale/soak.** N boxes for hours with realistic cadences; measure the
   verify gate (`$HUITZILOPOCHTLI_MAX_VERIFY`) and decide whether check-in
   schedules need jitter.
4. **Service independence.** Either add optional engine-side probes or state
   plainly that uptime is box-observed only; today both are true.
5. **Score-preserving replacement**, if competitions ever allow swapping a
   dead box without losing its run.
6. **Admin rate limiting**, alongside the existing public-endpoint limiter.
7. **Multi-scenario boxes**, if a template ever needs more than one rubric at a
   time.
