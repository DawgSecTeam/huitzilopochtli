# Ranked-mode test matrix

Ranked test coverage and known gaps. Run `pytest --collect-only -q` to list
the collected cases. See [Testing guide](TESTING_GUIDE.md) for hands-on runs
and [Test tiers](tests/README.md) for fixture and environment details.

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

Ranked suites exercise real signing and verification. The pure-Python
Ed25519 backend can make suites with many check-ins take several minutes.

## Coverage matrix

| Area | Suites | What is pinned |
|---|---|---|
| Scenario model / build targets | `test_scenario_modes.py`, `test_boxes_contract.py`, `test_authoring_validate.py`, `test_boxbuilder_spec.py`, `test_engine_pool_config.py` | One `scenario.yaml`, two targets; an honor build never sees `ranked:` content; `mode` defaults and `--mode` overrides; `engine_url` resolution order; `${VAR}` pool expansion and its unset-variable error; pool validation (honor rejection, required keys, bad values); per-box `pools.yaml` override; `box.yaml` carries no host/password/mode |
| Handbook spoiler lint | `test_authoring_readme_lint.py` | Forensics answers in `theme.readme` block the compile; solution copy-paste, mutation commands, and planted paths warn; committed scenarios are checked for blocking spoilers |
| Services and SLA authoring | `test_services_compile.py`, `test_tcp_port_check.py` | `svc_` ids and rubric SLA entries, service-id collisions, `http_uptime`/`tcp_port` evidence |
| Enrollment and identity | `test_ranked_loopback.py`, `test_ranked_protocol_errors.py` | First-boot enroll, restart without re-enroll, token single-use/expiry/scenario mismatch, duplicate box, bad signature, Box-header tripwire |
| Check-in, seq, and queue | `test_ranked_loopback.py`, `test_ranked_protocol_errors.py`, `test_transport_and_collector.py`, `test_checkin_forensics_redaction.py` | Monotonic seq, replay → 409 with `last_seq`, hard-kill-mid-check-in recovery, offline queue flush in order, dead-lettering; live runs hide per-question forensics results, finished runs show them |
| Wire hardening | `test_ranked_protocol_errors.py`, `test_review_hardening.py` | Check order (box → schema → signature → scenario → seq); typed/range-bounded/nesting-capped bundles; answer-key redaction on raw bodies |
| Admin API authorization | `test_admin_endpoints.py`, `test_review_hardening.py` | Missing, wrong, and non-ASCII tokens; disabled admin endpoints; invalid token TTLs |
| Scoring and rubric | `test_evaluator.py`, `test_sla.py`, `test_rubric_codec.py`, `test_store.py`, `test_canon.py`, `test_schema.py` | Point-in-time evaluation, category sums, interval credit, per-version rubrics, deterministic tie-breaks, receipt clock |
| Adversary | `test_adversary_actions.py`, `test_adversary_oracle.py`, `test_ranked_adversary.py` | Closed action vocabulary, per-event deterministic seeding, in-window fire, at-most-once across resends/restarts, SLA outage floor |
| Engine resilience | `test_ranked_resilience.py`, `test_engine_reload.py`, `test_server_drain.py`, `test_ranked_loopback.py` | Scores/seq/T0 survive restart; verify-gate 503 backpressure and retry convergence; token-enroll race has exactly one winner |
| Engine reload | `test_engine_reload.py`, `test_server_drain.py` | SIGTERM drains active requests and portal work, closes SSE, and preserves competition state. The first sweep resumes pending work and handles scheduled End. |
| Multiple live competitions | `test_multi_competition.py`, `test_claims.py`, `test_competition.py`, `test_admin_scenarios.py`, `test_store.py` | Two to N competitions live at once: independent boards and pools, per-competition provisioning locks, warm-job cap/queue, sweeper failure isolation and auto-end, teardown that never touches a sibling slug's clones, join-code uniqueness across competitions, a live-pinned version surviving a bump, and `/leaderboard` ambiguity |
| Competition domain | `test_competition.py` | Join/run clock/max players/expiry, one live slot per player, leave forfeit, ended-only delete, active-name block, removed-name reuse, service rows, shared rank for equal totals |
| Claims and pools | `test_claims.py` | Per-competition `ensure_pool` (provision/reuse/template mismatch/409/recovery/missing block), prebind-disabled fallback, ticket polling, backoff, code rotation, owned and externally managed pool cleanup, missing-config clone sweep, delete-404 success, pin retention while a destroy is pending, codes never exposed; multi-entry pre-deploy warms **every** lineup pool under its own name, and teardown recognises stored pools with older names |
| Competition HTTP/UI | `test_competition_http.py`, `test_competition_admin_ui.py`, `test_web_pages.py`, `test_admin_scenarios.py` | Public join → signed `/join` → check-in → leaderboard → admin End over real HTTP; Basic login + CSRF; page polling/theme/gating; boxes-only scenario picker (engine parses boxes/*/scenario.yaml; versions never rendered, non-current refused) |
| Reports and CLI | `test_reporter.py`, `test_huitz_cli.py`, `test_join_start.py`, `test_win_join_launcher.py` | Hardening/service split, event clock + position, 10-tick service strip, `huitz join` starts the unit on POSIX and Windows, and the Windows desktop joiner: UAC-then-prompt flow, code normalization identical to the engine's, delegation to `agent.join` (never a second implementation), the no-tkinter and declined-consent fallbacks |
| Deploy pre-flight | `test_deploy_guard.py`, `test_engine_reload.py` | Live competition reporting, missing drain capability warning, service restart, and verification of a new process. |
| Packaging | `test_zipapp.py` | The built `.pyz` ranked against a local engine; source-tree/zipapp equivalence |
| Boxbuilder | `tests/integration/boxbuilder/`, `tests/unit/test_boxbuilder_*.py` | compile/plant/install/package, competition mode (no token, agent unit left stopped), mode flags, no deployment facts in specs, engine client, the Windows install's joiner placement + `verify`'s `join.launcher` gate |
| Live VMs | `tests/proxmox/*` | Honor distribution, every check type on Ubuntu/Fedora, Windows checks + install, ranked across two real machines — see `tests/README.md` |
| Live range campaign (manual) | — | Eight scenarios on one cluster, concurrent competitions, join storm, forensics answer scoring (wrong/blank/correct), disqualify + VM release, close-join, code reissue revocation, mid-run engine restarts, Windows break/fix score movement |

## Harness facts that change how you debug

- **Real processes, real sockets.** Integration tests start
  `python3 -m engine.server` and `python3 -m agent` subprocesses on
  loopback with SQLite and real signing. Portal integration uses a fake portal.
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
## Known limits and coverage gaps

- Scored services use box-reported evidence. See [Trust model](architecture.md#3-trust-model--explicit-non-guarantees).
- Idle connections can hold connection slots for 30 seconds.
- Chunked request bodies receive a generic 400.
- Boxes that exhaust the signed 64-bit sequence range cannot submit another
  check-in under the same identity.
- Replacing a bound box does not migrate its score or SLA state.
- Seats start at different times. Treat live standings as progress and use
  the final standings after End.
- Each box identity is scored against one scenario.
- Long-duration and scale coverage remains manual. The engine exposes
  verify-gate saturation, check-in latency, and HTTP load at
  `GET /admin/api/metrics`.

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
