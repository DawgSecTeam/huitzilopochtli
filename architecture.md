# Huitzilopochtli Architecture

Authoritative specification of what **huitzilopochtli** aims to achieve, its non-negotiable invariants, trust boundaries, data contracts, and runtime behavior. When code and intuition diverge, check against this document.

---

## 1. Purpose & Modes

**huitzilopochtli** is a defensive security-hardening **scoring engine** for Linux and Windows targets. External tooling (`nakon` + `vulndb`) plants vulnerabilities; huitzilopochtli collects on-box evidence, evaluates whether hardening objectives hold, tracks service availability and red-team resilience, and renders a positive-only score report.

Two operating modes share one collector and evaluator:

1. **Honor mode (offline self-scoring).** Runs entirely on the target box with zero network traffic. The agent verifies a signed manifest, collects evidence, evaluates locally against an obfuscated on-box rubric (`.score.dat`), and writes local HTML/JSON score snapshots.
2. **Ranked mode (centralized engine scoring).** The rubric, SLA ledger, competition clocks, and adversary schedule live exclusively on a central engine. On-box agents hold only a signed manifest of *what* to collect (`collect_params`), sign raw evidence check-ins with a per-box Ed25519 key, push them over HTTP(S), and render the engine's filtered response.
   - **Standalone ranked boxes** enroll once via an admin-minted enrollment token (`POST /enroll`).
   - **Ranked competitions** provision isolated VM pools per competition, seat teams via a browser join flow, bind disposable ranked boxes with one-time player codes (`huitz join` / `POST /join`), enforce per-seat countdown clocks, and rank teams on a live leaderboard.

---

## 2. Core Invariants

1. **§2.1 Collect / evaluate split.** Checks emit `Evidence` (`status`, structured `raw` facts, human `reason`), never pass/fail verdicts or point values. Scoring is a pure function `evaluate(manifest, rubric, evidence, service_credits=None) -> ScoreBreakdown` with zero I/O, subprocesses, or wall-clock reads.
2. **§2.2 Fail-closed evaluation.** Any collector status other than `OK` (`ERROR`, `TIMEOUT`, `UNAVAILABLE`) awards `0` points regardless of matcher polarity (including `not_equals`, `absent`, or `present: false`). Permission errors and unreadable targets must surface as `ERROR`, never masquerade as "absent."
3. **§2.3 Engine receipt clock is the sole scoring clock.** All timed logic—competition countdowns, SLA accrual, hysteresis windows, adversary firing, token/code expiry, and tie-breaking—uses the engine's monotonic/UTC receipt timestamp. Box-reported `timestamp_utc` is diagnostic only.
4. **§2.4 Zero answer-key or passive oracle leakage in ranked mode.** Ranked boxes never receive `rubric.json` or `.score.dat`. Ranked manifests strip `max_points`, strip identifying `display_title` prose to generic labels, use opaque sequential check IDs (`chk-001`…), and forbid collector scripts (`command_json`, `powershell_json`) from computing boolean pass/fail verdicts on-box. Handbooks (`theme.readme`) must pass spoiler linting without leaking forensics answers, fix commands, or planted identifiers.
5. **§2.5 Positive-only score disclosure.** Neither honor snapshots nor ranked `/checkin` responses ever name unfixed hardening checks (`vuln`) or clean `penalty`/`prohibited` checks—only earned fixes, active penalties, scored service states, and forensics progress. Forensics question verdicts (`correct: true`) are revealed while the run is live; unfixed/incorrect forensics answers are never disclosed, and forensics answers are never echoed in public or unauthenticated endpoints.
6. **§2.6 Push-only transport.** The engine never initiates connections into scored boxes. Boxes initiate outbound `/enroll`, `/join`, and `/checkin` requests; engine directives (`adversary` actions, `wall_message`, `next_checkin_s`, `run_over`) ride back in `/checkin` responses.
7. **§2.7 Closed-vocabulary, zero-egress adversary.** Engine-scheduled red-team events execute only from a hardcoded, audited action allowlist (`flush_firewall`, `kill_service`, `drop_inert_artifact`, `wall_message`) with strict parameter validation and **zero** network egress, callbacks, arbitrary shell execution, or privilege-escalation persistence.
8. **§2.8 Strict honor vs. ranked competition lineage.** Honor boxes cannot be converted into ranked competition boxes. Competition templates carry no rubric and no pre-minted enrollment token, start inert until bound by `huitz join` (or the Windows Desktop joiner), and belong to dedicated ranked templates.
9. **§2.9 Per-competition isolated pools & anchored teardown.** Managed pool names derive from immutable competition and lineup-entry identities. An external pool pin must match the ranked template and be exclusive to one lineup entry. Teardown uses the exact pool code or the anchored `<pool_name>-<digits>` student ID when the portal supplies a matching name or omits its pool label. A conflicting code takes precedence over the name. The engine retains teardown state through portal failures and processes each competition independently.
10. **§2.10 Single current scenario version from `boxes/`.** The engine loads scenarios directly from committed `boxes/*/scenario.yaml` sources and retains one current version per scenario name. Starting or creating competitions against stale versions is refused; in-flight live competitions protect all scenario versions across their entire multi-box lineup until finished.
11. **§2.11 Hard dependency boundaries.**
    - `common/` and `agent/` (shipped inside `agent.pyz`): **Python 3.10+ stdlib only**, plus vendored `common/crypto/ed25519.py`.
    - `engine/`: Python stdlib (`sqlite3`, `http.server`) + `PyYAML`.
    - `authoring/`, `boxbuilder/`, `debrief/`: build/operator-machine only (`PyYAML`, `paramiko`, `fpdf2`).

---

## 3. Trust Model & Explicit Non-Guarantees

- **Trusted:** Scenario authors and their Ed25519 signing key (`authoring.key`), the ranked engine host, its SQLite store, its receipt clock, and authenticated engine admins.
- **Untrusted in ranked mode:** Every scored VM. Players hold root/SYSTEM on their boxes and can read `agent.pyz`, `manifest.signed.json`, and `identity.json`, delay or replay requests, or forge collector outputs.
- **What ranked mode guarantees:** Off-box rubric secrecy, no passive check-ID/script oracle, cryptographic origin binding per enrolled box (`box_id` + Ed25519 public key + strictly monotonic `seq`), server-authoritative clocks, and isolated per-seat/per-competition state.
- **Explicit non-guarantees (documented, never hidden):** A root adversary who already knows the hardened state of a check can forge raw `Evidence` to claim it; self-reported service checks (`http_uptime`, `tcp_port`, `db_query`) are not external black-box network probes. Honor mode obfuscates `.score.dat` solely against casual `grep`/`cat` accidents, not determined root inspection.

---

## 4. System Topology

```
Authoring / Boxbuilder (build host)
  boxes/<box>/{scenario.yaml, nakon.json, box.yaml}
       │
       ├──► Honor target:  agent.pyz + manifest.signed.json + authoring_public_key.b64 + .score.dat
       └──► Ranked target: agent.pyz + manifest.signed.json + authoring_public_key.b64
                                  │
                    HTTPS push (/enroll | /join | /checkin)
                                  ▼
            Ranked Engine (engine/ + boxes/*/scenario.yaml + SQLite)
                     ├──► Workshop Portal API (per-competition VM pools & claims)
                     └──► Browser UI (player seats, live leaderboard, admin console)
```

---

## 5. Repository Layout

- `common/` — Dataclasses (`CheckSpec`, `Evidence`, `RubricEntry`, `Manifest`, `ScoreBreakdown`), canonical JSON, vendored Ed25519, pure evaluator, matcher registry, adversary validator, rubric codec, scenario compiler helpers.
- `agent/` — On-box CLI (`huitz`), collector runner, 13 check implementations, platform adapters (`systemd`, `openrc`, `windows`, package managers), queue-and-forward transport, closed adversary executor, positive-only board/HTML/JSON snapshotter, audio/desktop notifications.
- `authoring/` — YAML schema validator, handbook spoiler linter (`readme_lint.py`), manifest signer, build compiler.
- `engine/` — Threaded HTTP(S) server, `/enroll`, `/join`, `/checkin`, SLA state machine, adversary oracle, SQLite store, workshop pool/claim orchestrator, background sweeper, server-rendered web UI.
- `packaging/` — `agent.pyz` zipapp builder, engine bundle builder, systemd/OpenRC/Windows init scripts, Windows GUI joiner (`huitz-join-win.pyw`), report mirror sync, box reset (`rearm.py`).
- `boxbuilder/` — Four-step factory (`compile`, `plant`, `install`, `package`) + `lint`, `verify`, `seal-prepare`, `answer-key`, theming, and subprocess wrappers around `nakon` and `vulndb-cli`.
- `debrief/` — Post-competition read-only SQLite digest and per-team PDF report generator.
- `boxes/` — Authored scenarios (`scenario.yaml`, `nakon.json`, `box.yaml`, `assets/`).

---

## 6. Data & Scenario Contracts

### §6.1 Public Manifest vs. Secret Rubric
- **`CheckSpec` (public in `Manifest`):** `id`, `type`, `category` (`vuln` | `service` | `penalty` | `prohibited`), `collect_params` (inputs only—paths, service names, regexes, query strings, ports; never expected answers), `timeout_s`, optional `host`, optional `requires` (binaries or absolute paths on POSIX/Windows), `display_title` (`""` or generic in ranked), and `max_points` (`0` in ranked).
- **`ServiceSpec` (public in ranked `Manifest.services`):** `name`, `check_id`, `display`.
- **`RubricEntry` (secret in `Rubric`):** `check_id`, `category`, `max_points` (positive for `vuln`/`service`/`forensics`, negative for `penalty`/`prohibited`), `matcher` (tagged matcher spec), `display_title`, optional `sla` (`grace_seconds`, `hysteresis_k_down`, `hysteresis_k_up`, `penalty_per_ breach` / cap-forfeit parameters).
- **`Evidence` (wire & evaluator input):** `check_id`, `status` (`OK` | `ERROR` | `TIMEOUT` | `UNAVAILABLE`), `raw` (JSON-serializable dict), `reason` (human diagnostic), `duration_ms`.

### §6.2 Dual-Target Authoring (`scenario.yaml`)
Each `boxes/<box>/scenario.yaml` defines the base (`honor`) scenario plus an optional `ranked:` overlay (`engine_url`, extra `checks`, `services`, `adversary`, `pool`). Honor builds never read `ranked:`. Ranked `pool:` values may use `${HUITZILOPOCHTLI_POOL_*}` environment placeholders so committed files contain zero infrastructure secrets, hosts, passwords, or VMIDs.

---

## 7. Canonical Serialization & Cryptography

- **Canonical bytes (`common/canon.py`):** UTF-8 NFC-normalized JSON with lexicographically sorted object keys, compact separators (`","`, `":"`), ASCII-safe or deterministic UTF-8 encoding, and explicit rejection of `NaN`/`Infinity` floats.
- **Signing (`common/crypto/`):** Pure-Python RFC 8032 Ed25519 (32-byte seeds, 32-byte public keys, 64-byte signatures). Every signed document (`Manifest`, `/enroll`, `/join`, `/checkin`) signs canonical bytes of the payload minus its `signature` field.

---

## 8. Authoring & Compilation Pipeline

1. **Validate (`authoring/validate.py`):** Enforces schema types, unique IDs across `checks` and `forensics`, category/sign invariants (`vuln`/`service` > 0, `penalty`/`prohibited` < 0), matcher syntax, adversary allowlist rules, and platform-aware paths.
2. **Spoiler Lint (`authoring/readme_lint.py`):** Runs against the **pre-genericized** effective scenario. Blocks builds if forensics answers appear in `theme.readme`; in ranked builds, additionally promotes planted unit/user names, 6-word check-title paraphrases, finding-count reveals, and prose fix instructions to hard errors.
3. **Split & Sign (`authoring/compile.py`):** Emits `manifest.signed.json`, `authoring_public_key.b64`, and either `rubric.json` (honor, obfuscated to `.score.dat` with deterministic `mtime=0` gzip + XOR) or an engine scenario record (ranked). Input dicts are never mutated in place across builds.

---

## 9. On-Box Agent & Collector Lifecycle

- **Startup & Verification:** Loads `agent_config.json`, requires `authoring_public_key_path` unless `allow_unsigned_manifest: true` is explicitly set for dev fixtures, verifies `manifest.signed.json`, and acquires a non-blocking run lock (`.grade.lock`).
- **Precondition Gate (`requires`):** Checks binary lookup on `PATH` or filesystem existence (POSIX `/` and Windows drive paths). Missing prerequisites short-circuit to `CollectorStatus.UNAVAILABLE` (`0` points, excluded from solved/failed counts, surfaced as ungraded warnings).
- **Check Execution:** Runs each check within `timeout_s` (killing child process trees on timeout), isolating exceptions per check into `ERROR` or `TIMEOUT`.
  - Supported check types: `file_regex`, `permission`, `user_group` (both `/etc/group` supplementary members and `/etc/passwd` primary GID members, plus Windows local/AD groups), `service_state`, `package` (requiring `install ok installed` on dpkg, plus rpm/apk/Windows uninstall keys), `process_state`, `http_uptime`, `tcp_port`, `db_query`, `forensics_answer`, `registry_value` (failing closed on `PermissionError`), `command_json`, `powershell_json`.
- **Snapshot & Mirroring:** Derives a single positive-only board (`agent/board.py`) showing `total = hardening + forensics + service` (floored at `0`), writes `report.html` and `report.json` (`snapshot_version: 1`) atomically, and mirrors them safely with dropped privileges / reparse-point guards to interactive users (`~/Documents/huitzilopochtli/` on POSIX; `C:\Users\Public\Documents\huitzilopochtli\` on Windows) after **every** honor grade and **every** ranked check-in.

---

## 10. Pure Evaluator & Matchers

- **Categories:**
  - `vuln` & `forensics_answer`: award `max_points` (> 0) when `status == OK` and matcher passes; else `0`.
  - `penalty` & `prohibited`: award `max_points` (< 0) when `status == OK` and violation matcher matches; else `0`.
  - `service`: point-in-time pass/fail feeds the engine's stateful SLA ledger; `service_points` comes from accrued `service_credits` in ranked mode (`max_points` in stateless honor evaluation).
  - Total score is `max(0, hardening_points + forensics_points + service_points)`.
- **Matcher Integrity (`common/matchers.py`):** Strict boolean vs. integer distinction (`True != 1`, `False != 0`), bounded regex compilation, finite numeric bounds (`min <= max`), and forensics answer normalization that collapses whitespace, case-folds, and strips only surrounding quotation marks—preserving path/flag characters (`/`, `\`, `.`, `-`, `_`).

---

## 11. Ranked Engine, SLA Ledger & Competitions

### §11.1 Enrollment, Join & Check-in Verification Order
All unauthenticated write endpoints validate cheap state in SQLite **before** acquiring the bounded Ed25519 `VerifyGate` semaphore (preventing CPU exhaustion DoS):
1. Check protocol/agent version compatibility, request size, JSON schema, and token/join-code/box existence + status + expiry.
2. Verify Ed25519 signature over canonical payload bytes.
3. Commit state transitions inside a single atomic SQLite transaction (using `SAVEPOINT` for nested helpers, with WAL mode and `busy_timeout`).
4. Enforce strict `seq > last_seq` replay protection per `box_id`; queue-and-forward bursts drain oldest-first up to the server rate limit.

### §11.2 Competition, Team & Multi-Box Lineup Model
- **Seats & Teams:** A joined seat (`players` row) represents a team with a display name, roster, revocable invite, and one-time box join code. Each browser has a separate revocable session. Seat recovery requires a private captain credential.
- **Multi-Box Lineups (`competition_scenarios`, `competition_pools`, `run_slots`):** A competition has an ordered lineup of `1..N` distinct scenarios. Each scenario entry provisions its own workshop pool (`competition_pools`) and creates one `run_slot` per seat. Every admin action (`start`, `pool`, `reissue`, `retry-claim`, `release_box`, `remove`, `extend`, `cleanup`, `leaderboard`, `debrief`) operates uniformly across **all** lineup entries and slots, never only Entry 0.
- **Clocks:** One shared team clock (`started_at`, `ends_at`) starts on the seat's **first** bound box (`join_open` gates new seat creation, never box binding for already-seated teams). Admin overtime (`Extend`) advances `ends_at` (and resumes `finished` seats) using a clock-epoch-scoped run-over directive ID so final notifications fire again when overtime expires.
- **Post-Run Grace & Auto-End:** When `receipt_time >= effective_run_end` (`min(ends_at, scheduled_end)`), check-in scoring freezes, a `wall_message` directive notifies the box, `run_over: true` stops the agent loop, and VM console access remains open for a 30-minute read-only grace window (`finished_at + 1800s`) before automatic VM release. `auto_end` closes competitions once `scheduled_end` passes or all seats reach terminal/expired time—whether or not a workshop portal is configured.

### §11.3 Stateful SLA & Hysteresis (`engine/sla.py`)
- Service accrual begins at `T0 = seat.started_at` (or box `enrolled_at` outside competitions).
- Consecutive failures reach `hysteresis_k_down` to transition `UP -> DOWN`; consecutive passes reach `hysteresis_k_up` to transition `DOWN -> UP`.
- During initial `grace_seconds`, downtime does not forfeit cap. After grace, UP intervals accrue proportional points toward the remaining service cap while DOWN intervals forfeit cap proportionally. When an adversary action targets a service (`force_down`), uptime earned up to the adversary fire timestamp is credited before flipping the service `DOWN`.

---

## 12. Closed Adversary Model

- **Oracle (`engine/adversary_oracle.py`):** Evaluates scenario-authored cadence/jitter schedules against engine receipt time, records emitted events in `adversary_log`, and re-attaches unacknowledged directives until confirmed in `directives_executed` (at-least-once delivery; idempotent on-box dedup by `event_id`).
- **Allowlist (`agent/adversary/`):**
  - `flush_firewall`: resets firewall rules while ensuring default chain policies remain `ACCEPT` so box-to-engine check-ins are never bricked.
  - `kill_service`: stops a named non-agent service via the active `PlatformContext` (`systemd`, `openrc`, `windows`).
  - `drop_inert_artifact`: writes bounded inert text under `/tmp/huitz-adv/` or `/var/tmp/huitz-adv/` (rejecting symlinks, traversal, and Windows drive escapes).
  - `wall_message`: broadcasts plain UTF-8 text to logged-in terminals (`wall -n` with `text=True` on POSIX; `msg.exe *` on Windows).

---

## 13. Error & Failure Semantics

- **Collector errors** isolate to the failing check (`ERROR` / `TIMEOUT`) and never abort sibling checks or crash the agent loop.
- **Transport errors** (`5xx`, network unreachable, `429`) spool signed check-ins to a bounded local disk queue (`.queue`, max 120 entries, `0600`) and retry with exponential backoff + jitter; permanent `4xx` rejections (`400`, `401`, `403`, `409`) quarantine payloads without blocking fresh check-ins.

---

## 14. Wire Protocol & Versioning

- Every wire payload carries `protocol_version` and `schema_version` (`common/version.py`). Incompatible versions fail fast (`400`) on `/enroll`, `/join`, and `/checkin` before mutating tokens, seats, or sequence counters.
- `/enroll`, `/join`, and `/checkin` share the configured `checkin_interval_s` and compute effective run deadlines consistently (`min(player.ends_at, comp.scheduled_end)`).

---

## 15. Web & Session Security Requirements

- **Authenticated Player Sessions:** The `huitz_player` cookie must carry an HMAC-authenticated token bound to `server_secret` and an expiring server-side member session (`HttpOnly`, `SameSite=Lax`, `Secure` over TLS/HTTPS proxy). Raw `player_id` is never accepted as an unsigned bearer credential and is omitted from public leaderboard JSON.
- **Seat Confidentiality:** VM console `claim_url`s, `join_code`s, and `team_url`s are visible **only** to the authenticated seat holder (or authenticated admin). Public status endpoints (`/api/public/join/<id>/status`) must verify the caller's signed seat cookie before returning `claim_url`, and unauthenticated name-only seat takeover is forbidden.
- **Leaderboard Visibility Is Player-Facing Only:** `competitions.leaderboard_hidden` conceals standings on player surfaces (the competition page, the big screen, `public=True` JSON, and the public CSV/board exports). It is never an operator blinder: every admin-authenticated surface — the dashboard board card, the team-roster score column, the admin competition JSON, the results CSV, and an admin-authenticated `GET /leaderboard` — reads the full board via `leaderboard_payload(..., include_hidden=True)`.
- **Admin Security:** Admin login uses constant-time token comparison, IP rate limiting with bounded memory eviction, session rotation, `Secure` cookies over TLS, and CSRF tokens on all state-changing routes (including logout). Host/origin URL generation validates `Host` and only trusts proxy headers when configured, never shipping `127.0.0.1` as a production public URL. CSV exports neutralize formula prefixes (`=`, `+`, `-`, `@`, `|`, tabs/newlines, and leading-whitespace variants).

---

## 16. Local Key, Artifact & Repository Hygiene

- `artifacts/`, `*.key`, `.env`, `tests/proxmox/.env`, and generated answer keys/debriefs are gitignored (`0700` dirs, `0600` secret files) and never committed.
- Committed files (including plans, fixtures, and docs) must never contain live infrastructure IPs, Proxmox VMIDs, bridge names, passwords, or real student debrief artifacts.

---

## 17. Packaging, Boxbuilder & Multi-Platform Layout

- **POSIX (`/opt/.huitzilopochtli/`, `0700 root:root`):** Ships `agent.pyz`, `agent_config.json`, `manifest.signed.json`, `authoring_public_key.b64`, `.score.dat` (honor), and `/usr/local/bin/huitz` (`0755` copy). Report syncing drops privileges before deleting or writing files inside user home directories (`~/Documents/huitzilopochtli/`).
- **Windows (`C:\ProgramData\huitzilopochtli\`, `SYSTEM` + `Administrators` ACL):** Ships the same core artifacts plus `huitz-join-win.pyw` + Public Desktop shortcut on ranked boxes (avoiding undocumented `PATH` shims unless consistently documented and tested). In ranked mode, the installer never runs the infinite agent loop synchronously during `boxbuilder install`.
- **Template Sealing (`seal-prepare` & `rearm.py`):** Stops/disables init units, purges `identity.json`, `.enrolled`, `.last_score`, `.grade.lock`, `score_state.json`, adversary dedup state, `Forensics-Questions.txt`, and all per-user/Public report mirrors on both POSIX and Windows, and truncates `/etc/machine-id` to `0` bytes.

---

## 18. Reporting, CLI & Debrief

- **Unified Score Breakdown:** Player-facing reports, the CLI, the ranked dashboard, the public leaderboard, and debrief PDFs show the configured score components (**Hardening**, **Forensics**, **Services**). Each category can be omitted from the scenario. Competition views use the categories configured across the lineup. The headline total and countdown remain available when a category is omitted.
- **Debrief (`debrief/`):** Reads the engine SQLite store read-only across single- and multi-box (`run_slots`) competitions (including archived runs), maps check IDs to human rubric titles, excludes administrative `wall_message` directives from red-team attack counts, computes final standings (`rank`/`rank_total`), and sanitizes output filenames within `--out`.
