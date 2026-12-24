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

1. **§2.1 Collect / evaluate split.** Checks emit structured evidence. The pure evaluator, `evaluate(evidence, rubric, clock)`, returns a `ScoreBreakdown`. The injected clock timestamps that result. The engine accrues SLA points separately.
2. **§2.2 Fail-closed evaluation.** Any collector status other than `OK` (`ERROR`, `TIMEOUT`, `UNAVAILABLE`) awards `0` points regardless of matcher polarity (including `not_equals`, `absent`, or `present: false`). Permission errors and unreadable targets must surface as `ERROR`, never masquerade as "absent."
3. **§2.3 Engine receipt clock is the sole scoring clock.** Competition clocks, SLA accrual, and adversary scheduling use engine time. `created_wall_claim`, `collected_wall_claim`, and `collected_monotonic` are diagnostic.
4. **§2.4 Ranked rubrics stay on the engine.** The agent receives a signed manifest with collection inputs. Ranked compilation replaces authored hardening IDs and titles with opaque IDs and generic titles. Ranked handbooks must pass spoiler linting.
5. **§2.5 Positive-only score disclosure.** Player-facing reports show earned fixes, active penalties, scored service states, and forensics progress. During a ranked run the engine returns aggregate forensics points and withholds per-question results until the run ends. Public and unauthenticated endpoints never echo forensics answers.
6. **§2.6 Push-only transport.** The engine never initiates connections into scored boxes. Boxes initiate outbound `/enroll`, `/join`, and `/checkin` requests; engine directives (`adversary` actions, `wall_message`, `next_checkin_s`, `run_over`) ride back in `/checkin` responses.
7. **§2.7 Closed-vocabulary, zero-egress adversary.** Engine-scheduled red-team events execute only from a hardcoded, audited action allowlist (`flush_firewall`, `kill_service`, `drop_inert_artifact`, `wall_message`) with strict parameter validation and **zero** network egress, callbacks, arbitrary shell execution, or privilege-escalation persistence.
8. **§2.8 Strict honor vs. ranked competition lineage.** Honor boxes cannot be converted into ranked competition boxes. Competition templates carry no rubric and no pre-minted enrollment token, start inert until bound by `huitz join` (or the Windows Desktop joiner), and belong to dedicated ranked templates.
9. **§2.9 Per-competition isolated pools & anchored teardown.** Managed pool names derive from immutable competition and lineup-entry identities. An external pool pin must match the ranked template and be exclusive to one lineup entry. Teardown uses the exact pool code or the anchored `<pool_name>-<digits>` student ID when the portal supplies a matching name or omits its pool label. A conflicting code takes precedence over the name. The engine retains teardown state through portal failures and processes each competition independently.
10. **§2.10 Single current scenario version from `boxes/`.** The engine loads scenarios directly from committed `boxes/*/scenario.yaml` sources and retains one current version per scenario name. Starting or creating competitions against stale versions is refused; in-flight live competitions protect all scenario versions across their entire multi-box lineup until finished.
11. **§2.11 Hard dependency boundaries.**
    - `common/` and `agent/` (shipped inside `agent.pyz`): **Python 3.10+ stdlib only**, plus vendored `common/crypto/ed25519.py`.
    - `engine/` requires the stdlib and PyYAML. The engine can use the optional native Ed25519 backend described in §7.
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
- `agent/` — On-box collector, platform adapters, check-in transport, directive executor, score reports, notifications, and the `huitz` console on POSIX.
- `authoring/` — YAML schema validator, handbook spoiler linter (`readme_lint.py`), manifest signer, build compiler.
- `engine/` — Threaded HTTP(S) server, `/enroll`, `/join`, `/checkin`, SLA state machine, adversary oracle, SQLite store, workshop pool/claim orchestrator, background sweeper, server-rendered web UI.
- `packaging/` — `agent.pyz` zipapp builder, engine bundle builder, systemd/OpenRC/Windows init scripts, Windows GUI joiner (`huitz-join-win.pyw`), report mirror sync, box reset (`rearm.py`).
- `boxbuilder/` — Four-step factory (`compile`, `plant`, `install`, `package`) + `lint`, `verify`, `seal-prepare`, `answer-key`, theming, and subprocess wrappers around `nakon` and `vulndb-cli`.
- `debrief/` — Post-competition read-only SQLite digest and per-team PDF report generator.
- `admin_mcp/` — Stdio MCP bridge exposing authenticated admin inspection and competition workflows to agent runners.
- `boxes/` — Authored scenarios (`scenario.yaml`, `nakon.json`, `box.yaml`, `assets/`).

---

## 6. Data & Scenario Contracts

### §6.1 Public Manifest vs. Secret Rubric
- **`CheckSpec` (public manifest)** carries `id`, `type`, `category`, `host_id`, `collect_params`, `display_title`, `display_max_points`, and optional `timeout_s`, `is_sla`, and `requires`. Categories are `vuln`, `penalty`, and `prohibited`. Collection parameters specify the facts to collect.
- **Service metadata** associates a service ID and display name with its collector check ID.
- **`RubricEntry` (honor box or ranked engine)** carries `check_id`, `category`, `matcher`, `points`, `display_title`, and optional `sla`. SLA parameters are `interval_s`, `points_per_interval`, `hysteresis_fail_n`, `hysteresis_ok_n`, and `max_intervals_per_checkin`.
- **`Evidence`** carries `check_id`, `check_type`, `host_id`, `status`, `raw`, `reason`, and diagnostic timestamps. See [the schema](common/schema.py) for serialization and validation.

### §6.2 Dual-Target Authoring (`scenario.yaml`)
Each `boxes/<box>/scenario.yaml` defines the base (`honor`) scenario plus an optional `ranked:` overlay (`engine_url`, extra `checks`, `services`, `adversary`, `pool`). Honor builds never read `ranked:`. Ranked `pool:` values may use `${HUITZILOPOCHTLI_POOL_*}` environment placeholders so committed files contain zero infrastructure secrets, hosts, passwords, or VMIDs.

---

## 7. Canonical Serialization & Cryptography

- **Canonical bytes (`common/canon.py`)** use NFC-normalized UTF-8 JSON, sorted keys, and compact separators. Nonfinite numbers and normalized key collisions are rejected.
- **Signing (`common/crypto/signing.py`)** uses Ed25519 with 32-byte seeds, 32-byte public keys, and 64-byte signatures. The optional `cryptography` backend falls back to the bundled pure-Python implementation when unavailable. The manifest stores its signature in `_signature`, which is excluded from the signed bytes. Agents send signatures for `/enroll`, `/join`, and `/checkin` in the request header.

---

## 8. Authoring & Compilation Pipeline

1. **Validate (`authoring/validate.py`)** checks scenario structure, unique IDs, point signs, matchers, check inputs, and the adversary allowlist.
2. **Spoiler Lint (`authoring/readme_lint.py`):** Runs against the **pre-genericized** effective scenario. Blocks builds if forensics answers appear in `theme.readme`; in ranked builds, additionally promotes planted unit/user names, 6-word check-title paraphrases, finding-count reveals, and prose fix instructions to hard errors.
3. **Split & Sign (`authoring/compile.py`):** Emits `manifest.signed.json`, `authoring_public_key.b64`, and either `rubric.json` (honor, obfuscated to `.score.dat` with deterministic `mtime=0` gzip + XOR) or an engine scenario record (ranked). Input dicts are never mutated in place across builds.

---

## 9. On-Box Agent & Collector Lifecycle

- **Startup & Verification:** Loads `agent_config.json`, requires `authoring_public_key_path` unless `allow_unsigned_manifest: true` is explicitly set for dev fixtures, verifies `manifest.signed.json`, and acquires a non-blocking run lock (`.grade.lock`).
- **Precondition Gate (`requires`):** Checks binary lookup on `PATH` or filesystem existence (POSIX `/` and Windows drive paths). Missing prerequisites short-circuit to `CollectorStatus.UNAVAILABLE` (`0` points, excluded from solved/failed counts, surfaced as ungraded warnings).
- **Check execution** isolates collector errors and applies check timeouts. Checks that spawn subprocesses apply their own subprocess timeouts.
  - Supported check types: `file_regex`, `permission`, `user_group` (both `/etc/group` supplementary members and `/etc/passwd` primary GID members, plus Windows local/AD groups), `service_state`, `package` (requiring `install ok installed` on dpkg, plus rpm/apk/Windows uninstall keys), `process_state`, `http_uptime`, `tcp_port`, `db_query`, `forensics_answer`, `registry_value` (failing closed on `PermissionError`), `command_json`, `powershell_json`.
- **Snapshot and mirroring.** The agent builds the score board from the available results, writes `report.html` and `report.json`, and mirrors them to `~/Documents/huitzilopochtli/` on POSIX or the Public Documents profile on Windows.

---

## 10. Pure Evaluator & Matchers

- **Categories:**
  - Vulnerability and forensics checks award `points` when evidence is OK and the matcher passes.
  - A `penalty` deducts points when its requirement fails. A `prohibited` check deducts points when its matcher finds the prohibited state. Both require OK evidence.
  - The engine scores entries with SLA parameters separately from the point-in-time evaluator.
  - The total sums hardening points, forensics points, and accrued service points.
- **Matchers** distinguish booleans from integers and bound regex and numeric inputs. Forensics normalization case-folds, collapses whitespace, and removes surrounding quotes, placeholders, and trailing sentence punctuation.

---

## 11. Ranked Engine, SLA Ledger & Competitions

### §11.1 Enrollment, Join & Check-in Verification Order
Enrollment and join validate tokens or codes before signature verification, then commit the bind atomically. Check-in validates the bundle and finds the enrolled box before verification. The write transaction enforces the scenario and sequence for each box. Requests that exceed the verify gate capacity receive HTTP 503.

### §11.2 Competition, Team & Multi-Box Lineup Model
- **Seats & Teams:** A joined seat (`players` row) represents a team with a display name, roster, revocable invite, and one-time box join code. Each browser has a separate revocable session. Seat recovery requires a private captain credential.
- **Multi-Box Lineups (`competition_scenarios`, `competition_pools`, `run_slots`):** A competition has an ordered lineup of `1..N` distinct scenarios. Each scenario entry provisions its own workshop pool (`competition_pools`) and creates one `run_slot` per seat. Every admin action (`start`, `pool`, `reissue`, `retry-claim`, `release_box`, `remove`, `extend`, `cleanup`, `leaderboard`, `debrief`) operates uniformly across **all** lineup entries and slots, never only Entry 0.
- **Clocks:** One shared team clock (`started_at`, `ends_at`) starts on the seat's **first** bound box (`join_open` gates new seat creation, never box binding for already-seated teams). Admin overtime (`Extend`) advances `ends_at` (and resumes `finished` seats) using a clock-epoch-scoped run-over directive ID so final notifications fire again when overtime expires.
- **Post-run access and End.** When the engine reaches the effective run deadline, scoring freezes. A finished check-in returns the final score and a run-end notification. VM access remains available for the configured post-run window, which defaults to 30 minutes. The engine ends the competition at its scheduled deadline. Auto-end can finish a competition after joins close and its seats have finished.

### §11.3 Stateful SLA & Hysteresis (`engine/sla.py`)
- The first observation initializes the service state and credit timestamp.
- Failures move an UP service to DOWN at `hysteresis_fail_n`. Successful observations restore a DOWN service at `hysteresis_ok_n`.
- Each complete UP interval earns `points_per_interval` up to `max_intervals_per_checkin`. DOWN time earns no credit.
- A scheduled outage forces the service DOWN while it remains unrestored. The engine credits eligible UP intervals through the outage start.

---

## 12. Closed Adversary Model

- **Oracle (`engine/adversary_oracle.py`)** evaluates authored schedules against the engine receipt clock and records issued events in `adversary_log`. Check-in responses carry the issued directives and the agent records executed event IDs locally to avoid repeating them.
- **Allowlist (`agent/adversary/`):**
  - `flush_firewall`: resets firewall rules while ensuring default chain policies remain `ACCEPT` so box-to-engine check-ins are never bricked. On Windows that is `netsh advfirewall reset` immediately followed by `netsh advfirewall set allprofiles state off` — a bare reset also re-enables filtering with the default inbound-block policy, which on the WS2022 templates disables the Remote Desktop rules and locks players out of their console (verified live: new RDP refused, existing sessions killed by network timeout); disabling all profiles right after leaves the effective policy `ACCEPT`, matching the POSIX flush+`ACCEPT` branches. Each netsh command runs in its own `try` block with a generous timeout and the disable is repeated: firewall operations can take minutes on a cold policy store and a timed-out reset can still land its effects server-side, so a shared `try` could skip the disable and leave the box bricked (verified live).
  - `kill_service`: stops a named non-agent service via the active `PlatformContext` (`systemd`, `openrc`, `windows`).
  - `drop_inert_artifact`: writes bounded inert text under `/tmp/huitz-adv/` or `/var/tmp/huitz-adv/` (rejecting symlinks, traversal, and Windows drive escapes).
  - `wall_message`: broadcasts plain UTF-8 text to logged-in terminals (`wall -n` with `text=True` on POSIX; `msg.exe *` on Windows).

---

## 13. Error & Failure Semantics

- **Collector errors** isolate to the failing check (`ERROR` / `TIMEOUT`) and never abort sibling checks or crash the agent loop.
- **Transport errors.** The agent queues signed check-ins on disk and retries at its check-in cadence. It drains the oldest queued bundles first and removes or dead-letters permanent rejections. The queue keeps up to 500 bundles.

---

## 14. Wire Protocol & Versioning

- `/enroll`, `/join`, and `/checkin` check `agent_version` compatibility. Check-in bundles also carry `schema_version`. Unsupported versions are rejected before state changes.
- Enrollment and join return the configured check-in interval. Check-in responses can include the next interval and effective run deadline.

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

- **POSIX.** The installer places the agent under `/opt/.huitzilopochtli/` and installs `/usr/local/bin/huitz`. The honor directory is root-only. The ranked manifest and config are readable for the player CLI while identity files remain private.
- **Windows.** The installer places the agent under `C:\ProgramData\huitzilopochtli\` with SYSTEM and Administrators ACLs. Ranked boxes use the Public Desktop joiner and leave the scheduled scoring task stopped until binding.
- **Template sealing.** Use `seal-prepare` to remove run state and reset the platform identity before converting a VM to a template. See [the deployment procedure](boxbuilder/DEPLOY.md#step-4--seal).

---

## 18. Reporting, CLI & Debrief

- **Unified Score Breakdown:** Player-facing reports, the CLI, the ranked dashboard, the public leaderboard, and debrief PDFs show the configured score components (**Hardening**, **Forensics**, **Services**). Each category can be omitted from the scenario. Competition views use the categories configured across the lineup. The headline total and countdown remain available when a category is omitted.
- **Debrief (`debrief/`):** Reads the engine SQLite store read-only across single- and multi-box (`run_slots`) competitions (including archived runs), maps check IDs to human rubric titles, excludes administrative `wall_message` directives from red-team attack counts, computes final standings (`rank`/`rank_total`), and sanitizes output filenames within `--out`.
