# Ranked competitions — operator runbook

How to put a ranked competition on the engine: commit a scenario under
`boxes/`, create and start the competition, build the ranked template it
hands out boxes from, then end and release it. The engine contract is
`architecture.md`; building and sealing a box is `boxbuilder/README.md` +
`boxbuilder/DEPLOY.md`.

Use placeholders, never committed values: `$HUITZILOPOCHTLI_ENGINE_URL`,
`$HUITZILOPOCHTLI_ADMIN_TOKEN`, `$HUITZILOPOCHTLI_WORKSHOP_URL`,
`$HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD`, `$HUITZILOPOCHTLI_WORKSHOP_SECRET`,
`<box>`, `<clone-address>`, `<template-vmid>`. The engine is HTTP unless
`$HUITZILOPOCHTLI_TLS_CERT`/`$HUITZILOPOCHTLI_TLS_KEY` are set; put TLS in
front. Admin auth is a header token or HTTP Basic; public pages are open.

## 1. Write and commit the scenario

One authored file per box: `boxes/<box>/scenario.yaml`. Its base content is
the **honor** box; an optional top-level `ranked:` block holds only what a
ranked build needs — `engine_url`, extra `checks`, scored `services`, the
`adversary` schedule, and the workshop `pool`:

```yaml
scenario:
  name: "Ranked Demo"
  version: 1
  mode: honor                 # default build target
  hosts: ["localhost"]

checks:
  - {id: banner, type: file_regex, category: vuln, max_points: 10,
     display: "Status file says hardened",
     collect: {path: /etc/huitz-demo-status, extract: '(hardened|vulnerable)'},
     expect: {equals: hardened, points: 10}}

ranked:
  engine_url: "http://127.0.0.1:8080"   # placeholder; overridden at build time
  services:
    - {id: web, display: "Demo web", type: http_uptime, interval_s: 30,
       collect: {url: "http://127.0.0.1:8081/health"},
       expect: {equals: 200, field: status},
       points_per_interval: 1, max_intervals_per_checkin: 3}
  adversary:
    events:
      - {id: kill-demo-web, action: kill_service, window_s: [20, 40],
         params: {service: "huitz-demo-web"}, affects_check: web}
```

- **`scenario.mode` is the default target.** `honor` builds the base as an
  honor box and, with a `ranked:` block, the same file as a ranked box under
  `--mode ranked`; `ranked` is ranked-only and refuses an honor build.
- **An honor build never reads `ranked:`**, so ranked checks, services,
  adversary, and pool cannot leak into an honor manifest or rubric.
- **Engine address:** `--engine-url` > `$HUITZILOPOCHTLI_ENGINE_URL` >
  `ranked.engine_url`. The committed loopback URL is the "not configured"
  placeholder; `install` warns when a build still uses it.
- **Scored services** compile to `svc_<id>` checks with SLA parameters; the
  box probes itself, so uptime is self-reported, not independent network
  verification.
- **Scoring categories are optional.** Omit `checks` and `ranked.checks` for
  a box without hardening scoring. Omit `ranked.services` (or top-level
  `services` in a ranked-only file) and any legacy inline SLA checks for a
  box without uptime scoring. Forensics can run on its own. The competition
  pages show the categories enabled across the lineup.

Compile the record and upload it (`--no-bundle` needs neither nakon nor
vulndb; a scenario carrying a `pool:` block also needs the vars from §3.1):

```bash
export HUITZILOPOCHTLI_ENGINE_URL=https://<engine-host>
python3 -m boxbuilder compile --spec boxes/<box>/box.yaml --mode ranked \
  --no-bundle --out artifacts/<box>-ranked
curl -sS -X POST "$HUITZILOPOCHTLI_ENGINE_URL/admin/scenarios" \
  -H 'Content-Type: application/json' \
  -H "X-HUITZILOPOCHTLI-Admin-Token: $HUITZILOPOCHTLI_ADMIN_TOKEN" \
  --data-binary @artifacts/<box>-ranked/engine_record.json
```

The engine does not need the compiled record at all: it parses the committed
`boxes/<box>/scenario.yaml` files itself, and **the admin picker lists exactly
that folder** (`$HUITZILOPOCHTLI_BOXES_DIR`, default `<app dir>/boxes` — the
deployment bundle ships it). Each scenario appears once, at its current
authored version; versions are never shown in the UI. Running a competition
against anything but the current version is refused — when you bump
`scenario.version`, end and recreate (or rerun) competitions on the new
version; there is no backwards compatibility. `POST /admin/scenarios` is
tooling-only: an upload only seeds the scoring cache and never adds a picker
entry.

## 2. Create and start a competition

Admin console `/admin/competitions/new`, or `POST /admin/api/competitions`:

```bash
curl -sS -X POST "$HUITZILOPOCHTLI_ENGINE_URL/admin/api/competitions" \
  -H 'Content-Type: application/json' \
  -H "X-HUITZILOPOCHTLI-Admin-Token: $HUITZILOPOCHTLI_ADMIN_TOKEN" \
  -d '{"name": "Friday Night Ranked", "scenario_name": "Ranked Demo",
       "max_players": 32, "duration_s": 7200}'
```

`scenario_version` may be omitted — it defaults to the box folder's current
version for that scenario; an explicit older version is refused.

A **multi-box competition** takes a lineup instead: `"scenarios":
[{"name": "…", "version": N}, …]` in the API, or the scenario multi-select
in the form. The boxes-only rule applies **per entry**: every scenario must
be current on the engine, and creating, starting, or rerunning against a
stale version of any entry is refused.

Fields: **name** (slug derived; the API also takes an explicit one — that is
`/c/<slug>`), **scenario** (or a **scenarios** lineup), **max players** (hard
cap; each seat is one team, so this caps teams), **max members per team**
(per-seat team size, the captain counted), **run duration** (each seat's clock starts
at its first box bind; no pause), **accent**. There is **no pool field**: the
first claim provisions a private dispenser pool from the scenario's `pool:`
block (§3.1) — one pool **per lineup entry** in a multi-box competition.

**Start** moves `draft → live` and opens joins; **Close joins** stops new
players without ending runs; **End** freezes every run and the board. A draft
can be **discarded** the same way (End on the draft page): it becomes ended and
the normal end cleanup runs, so an abandoned draft cannot strand its
pre-deployed pool. An ended competition can be **rerun** (fresh, same settings)
or **removed** — removal releases its VMs, cleans its pool, and deletes the
competition and its slots; boxes and scores remain as history. **Remove** sits
on the ended row in the `/admin` list as well as on the competition page, so a
past event can be cleared without opening it; either way it is behind a
confirmation. Rows that are still draft or live offer no Remove, because the
engine refuses to delete a competition out from under its players.

**Extend** (live competitions only) grants overtime: every running clock slides
forward by the given minutes, and a run the receipt clock has already frozen as
finished restarts on the same deadline as everyone else (its VM, scores, and
rank are untouched — the next check-in just keeps scoring). This is engine
metadata only — it never pauses a clock or moves the box side; the workshop
portal's reclaim clock is bumped alongside when the new deadline closes on it.
Slots that never claimed a box have no clock to move; removed and disqualified
slots are never resurrected.

**Schedule the end** (draft and live competitions) sets a wall-clock time at
which the competition ends itself: within one sweep interval (~15 s) of the
moment, the sweeper runs the exact admin-End path — every run still in
progress stops, scores freeze, and the pool is torn down. Set or change it in
the **Scheduled end** field on the competition page (server-local time; the
field shows the live countdown) and clear it with **Cancel**. Competitors see
the countdown on the competition board, the big screen, and their own run
page, and a box that checks in after the moment is already stopped even
before the sweep persists the end. Two interactions to know: **Extend moves a
scheduled end along with the overtime** (otherwise the extension would be
silently cut off at the old wall time), and **starting a competition whose
scheduled end has already passed clears the schedule** (and says so) instead
of ending the fresh competition on the next tick. A rerun never inherits a
schedule. Over the API the field is a form field holding a local
`datetime-local` value (empty cancels):

```bash
curl -sS -X POST "$HUITZILOPOCHTLI_ENGINE_URL/admin/api/competitions/<id>/schedule-end" \
  -H "X-HUITZILOPOCHTLI-Admin-Token: $HUITZILOPOCHTLI_ADMIN_TOKEN" \
  -d 'ends_at=2026-11-14T17:00:00'
```

**Pause the competition** (live competitions only) freezes the whole event and
cuts VM access, then gives the paused interval back when you resume. It is the
one operator action for a between-period break; it is not an End and it is not a
clock pause:

- The engine freezes **scoring, SLA, adversary scheduling, claim/release work,
  auto-end and scheduled-end** for that competition. Check-ins are still
  acknowledged (seq/evidence recorded) but return the last stored score with
  forensics hidden; no score/SLA row is written, no run is finished or walled,
  and no VM is released. `/api/public/join/<id>/open` returns 410 and claims are
  refused while paused.
- The engine asks the **workshop portal** to cut every pool this competition
  uses: the portal marks the pool paused (new claims/opens/reconnects refused),
  **suspends** each VM (state preserved; `suspend` to disk by default, or
  `stop` if configured), and freezes the portal's claim expiry/reaper so no box
  is reclaimed during the break. The portal must be a release that has the
  pool pause endpoint; an older portal reports unsupported and the engine keeps
  the freeze with a `cut_failed` warning (the cut is then manual).
- **Resume** calls the portal first (VMs resumed/started, expiry extended by the
  pause), then the engine applies the exact paused interval on the engine
  receipt clock: every active seat's `ends_at` moves by its pause overlap,
  finished-but-bound seats keep their post-run investigation window, the
  scheduled end moves, and every SLA credit clock is shifted by the pause so
  service uptime is neither credited nor penalized during it. Adversary windows
  use a per-seat schedule offset, so overdue events do not fire as a burst.
- States are visible in the admin page and audit: `pausing` (portal cut
  running), `paused`, `cut_failed` / `resume_failed` (portal unreachable; the
  freeze stays and the sweeper retries every tick), `resuming`. Pause/resume
  are idempotent; a second pause is refused, a second resume is refused once
  the freeze is gone, and **End** still wins (it tears the pool down).
- Because the pause pays back the interval as an overtime extension at resume,
  the run clock remains the engine's fixed-duration receipt clock — the box
  clock is never read and the interval is not a "clock pause". Slots that never
  bound a box have no clock to move; runs already finished/released/removed
  before the pause are not resurrected. A run whose deadline falls inside a
  pause is neither finished nor released. A browser that already holds a
  Guacamole session is cut by the VM suspend, not the engine link; its client
  may linger until its own timeout. `stop` cuts cleanly but can lose
  in-memory state and leave a service down, so `suspend` is the default.
- Scheduling a new end while paused is refused (it would be double-shifted);
  resume first. Set the portal's Guacamole link TTL ahead of the event if you
  want old console links to go stale quickly after resume.

```bash
curl -sS -X POST "$HUITZILOPOCHTLI_ENGINE_URL/admin/api/competitions/<id>/pause" \
  -H "X-HUITZILOPOCHTLI-Admin-Token: $HUITZILOPOCHTLI_ADMIN_TOKEN"
curl -sS -X POST "$HUITZILOPOCHTLI_ENGINE_URL/admin/api/competitions/<id>/resume" \
  -H "X-HUITZILOPOCHTLI-Admin-Token: $HUITZILOPOCHTLI_ADMIN_TOKEN"
```

The pause action blocks until the portal cut job finishes or the bounded
timeout expires; on timeout the freeze stays and the sweeper retries.

**When a run's clock ends, the box gets a wall and a 30-minute window.** The
first check-in past the run's `ends_at` freezes the score and issues an
engine-issued `wall_message` directive (agent-reserved action; a scenario
cannot author it) that walls every terminal on the box: scoring has stopped,
the box stays up for the post-run access window to investigate, and is shut
down and deleted when it closes. The window is `HUITZILOPOCHTLI_POST_RUN_GRACE_S`
(default 1800 s); the claim sweeper closes it — a bound box whose run end
(receipt clock: `finished_at` when a check-in confirmed expiry, else
`ends_at`) is past the window is released, which destroys the clone and
frees the seat for the next claim. The run-over response also re-renders the
box's final board with the frozen score's forensics results: a wrong answer
shows as **answered — not correct** (per-question results are hidden until
exactly this moment — during the run they would be an oracle for iterating
answers). Within the window the player keeps the box but nothing scores; an
admin can end the window early on the roster (**Release box**), and ending
the competition (End, or auto-end — which
waits until the last window would have closed before releasing the pool)
tears every box down as before. A window that has closed is final: Extend
skips such slots (`reason: box released`) because there is no agent left to
resume.

**End also tears the pool down.** It releases claimed VMs, destroys the pool's
remaining pre-provisioned clones, and deletes the pool configuration. If the
portal is unreachable the pool pin is kept and the sweeper retries. Ending
seconds after the first claim is safe: the engine waits briefly for clones
that are still registering, then sweeps again after deleting the pool. If the
pool config is already gone, it still enumerates the portal's VMs by pool
code/student_id and destroys the clones; a DELETE 404 is success, and the pin
survives until a fresh listing shows zero VMs.

## 2.1 Running several competitions at once

Any number of competitions can be live on one engine. Each owns its own
players, clock, board, and managed pools. Managed pool names include the
competition ID and a lineup-entry ID. The engine evaluates clock transitions
before dispatching portal work independently for each competition.

What to know before a day of back-to-back events:

- **Stagger the pre-deploys.** The portal accepts one provision job and one
  destroy job at a time. A second pre-deploy is queued (the admin page shows
  "Queued"). When the portal already has a destroy job, End freezes the event
  and schedules another cleanup attempt with fresh VM ownership information.
- **End before rerunning.** A rerun creates a new competition and new pools.
  Use `python3 -m engine.cleanup --slug <old-slug>` or `--all-ended` to
  retry interrupted teardown. The engine keeps an ended competition until
  its cleanup succeeds, then Remove archives the team results and roster.
- **A version bump keeps live runs alive.** The serving cache retains the
  version a live competition pins; create/start/rerun still refuse anything but
  the folder's current version, and the retained row is purged after that
  competition ends.
- **Auto-end.** Tick it on the new-competition form (or toggle it on the
  competition page) and the sweeper ends the competition once joins are closed
  and every run has finished *plus its post-run access window has closed*,
  releasing the pool without an operator.
- **Schedule the end.** For a hard finish line (venue closes, next event
  starts) set a **Scheduled end** on each competition page: the competition
  ends itself at that wall time, runs still in progress included. Independent
  of auto-end — whichever fires first wins.
- **A player is in one competition at a time** (by cookie and by live display
  name). Overlapping rosters produce "already competing in X" join failures;
  that is intentional, not a bug.
- **`/leaderboard?scenario=` is ambiguous with several competitions.** It
  answers `400` with the candidate slugs; use `?competition=<slug>`. The
  competition pages and `/api/public/competitions/<slug>/leaderboard` are
  always per-competition.
- **Deploys are still engine-wide.** `/health` lists the live competitions and
  the deploy guard refuses while any is running (`HUITZ_DEPLOY_FORCE=1` to
  override); a mid-run code swap can orphan End-time cleanup.
- **`/join` is rate-limited by client IP.** Several events joining at once
  behind one NAT can exhaust the default budget and answer `429`; raise
  `$HUITZILOPOCHTLI_RATE_LIMIT_PER_MIN` / `$HUITZILOPOCHTLI_RATE_BURST` on the
  engine for the event window.
- **Recovering a stuck teardown:** `python3 -m engine.cleanup --all-ended
  --dry-run` lists every ended competition still holding a pool pin; drop
  `--dry-run` to release them in one pass (`--slug` still tears down one).

**Ties share a rank.** Equal totals get the same rank on the board, the
per-box report, and the CSV (standard competition ranking: `1, 2, 2, 4`).
Rows keep a stable display order, but that order does not change a tied
player's rank.

## 3. Build the ranked template

Ranked competition boxes are a separate lineage; an honor box is never
converted. Clone the sealed honor template, deploy the ranked competition
agent over it, verify, and seal that clone as the ranked template — the full
rollback/machine-id loop is `boxbuilder/DEPLOY.md`. Nothing is planted on this
clone:

```bash
export HUITZILOPOCHTLI_ENGINE_URL=https://<engine-host>
python3 -m boxbuilder compile --spec boxes/<box>/box.yaml --mode ranked \
  --no-bundle --out artifacts/<box>-ranked
python3 -m boxbuilder install --spec boxes/<box>/box.yaml --mode ranked \
  --competition --out artifacts/<box>-ranked --provider-host <clone-address>
```

Pass the **same engine URL** to both (or export it once): build state
fingerprints it and `install` refuses state from different inputs.
`--competition` mints no enrollment token and does not upload the scenario. It
places the agent, the signed manifest, the authoring public key, and an
`agent_config.json` whose `enrollment_token` is null — **no rubric, no engine
record, no answer key** — and leaves the agent unit (or Windows task)
disabled. The ranked manifest is also built to carry no *passive* answer
oracle: collectors ship raw facts only (no boolean verdicts in the scripts),
check ids and display titles are genericized at compile (the authored wording
stays engine-side and is sent back only for passed checks), and the handbook
lint blocks planted names / scored end-states in ranked builds. A root player
can still reverse-engineer the agent and forge evidence — that is the
documented, accepted limit — but cannot reconstruct the answer key by reading
the box's own files. Confirm no `identity.json*` or report artifacts remain, then seal;
`huitz join` enables and starts the unit on the player's clone.

**Seal on a network that can reach the engine.** A template on an isolated
bridge can only check in if that bridge's gateway allows the engine's port
(and only that port) and the engine has a return route to the bridge's subnet.
If either side is missing, `huitz join` times out and the box never checks in;
no engine-side fix can compensate.

**A reload is safe under a live field; a restart is the only swap you need.**
`systemctl restart huitzilopochtli-engine` drains rather than kills: the sweep
loop stops, live pages are closed, requests already being served — including a
claim the join page handed to a background thread — get to finish before the
process lets go of the port
(`HUITZILOPOCHTLI_DRAIN_TIMEOUT_S`, default 5 s). Nothing a live competition
depends on lives in the process: scores, per-seat run clocks, pool pins, claims
and pending releases are engine-DB state, and the first sweep after the restart
runs immediately, so a scheduled End or a claim retry that came due while the
engine was down fires the moment it is back. A reload therefore never destroys
anything — pool cleanup stays an explicit End action, and an interrupted one is
retried until the portal confirms it. `install.sh` reports which competitions
are live instead of refusing over them; the deploy steps and the tree-swap rules
are in `engine/deploy/README.md`.

```bash
python3 -m boxbuilder lint --all    # plant/check cross-check, every box
```

### 3.1 The scenario's `pool:` block

Each competition provisions **its own private pool** at the first claim,
cloned from the ranked template named in the scenario record's `pool:` block.
In a multi-box competition the block is read **per lineup entry** and every
entry provisions (and on End, destroys) its own pool. The engine never
selects among the portal's pre-existing pools, so a ranked competition can
never be handed an honor-mode box. Fields mirror the portal's
`POST /api/admin/provision` 1:1; deployment values are `${...}` placeholders
expanded at ranked-build time:

```yaml
ranked:
  pool:
    template_vm_id: "${HUITZILOPOCHTLI_POOL_TEMPLATE_VM_ID}"
    template_vm_access_method: vnc      # ssh | vnc | rdp
    template_vm_username: "${HUITZILOPOCHTLI_POOL_TEMPLATE_USER}"
    template_vm_password: "${HUITZILOPOCHTLI_POOL_TEMPLATE_PASSWORD}"
    vm_count: 2      # pre-provisioned; the dispenser clones more on demand
    # defaults: dispenser: true, private: true, group: Challenge,
    #           guac_link_ttl_seconds: 7200
```

When the engine parses `boxes/` directly, one global
`HUITZILOPOCHTLI_POOL_TEMPLATE_VM_ID` cannot describe several ranked boxes
that clone different templates. Put the deployment values in a local,
gitignored map keyed by scenario name:

```yaml
# /etc/huitzilopochtli/pools.yaml (0600; never committed)
scenarios:
  "Broadneck Post":
    template_vm_id: <template-vmid>
    template_vm_access_method: ssh
    template_vm_username: <template-login-user>
    template_vm_password: <template-login-password>
```

`HUITZILOPOCHTLI_POOLS_FILE` overrides the path. A box with no entry falls
back to the committed `${VAR}` expansion (single-box deployments). The
installer creates an empty map if none is supplied and copies one from
`HUITZ_POOLS_FILE` when given.

**The file must be readable by the engine's own user** (`huitz` under the
reference install — `chown huitz:huitz`, `chmod 600`). A root-owned 0600 file
fails the scan exactly like a malformed one: the store keeps serving the last
good mirror, claims answer *"the scenario has no pool provisioning block"*,
and nothing else looks wrong. The admin competition picker shows the error,
and the sweep loop repeats it to stderr on first sight and on every
change (`scenario sync: …` / `scenario sync: recovered`); a `Permission denied`
there names the user that must be granted read.

Add the block after the template is sealed (the VM id only exists then), then
recompile and upload. `compile` fails on an unset variable rather than
shipping an empty id or password:

```bash
export HUITZILOPOCHTLI_POOL_TEMPLATE_VM_ID=<template-vmid>
export HUITZILOPOCHTLI_POOL_TEMPLATE_USER=<template-login-user>
export HUITZILOPOCHTLI_POOL_TEMPLATE_PASSWORD='<template-login-password>'
python3 -m boxbuilder compile --spec boxes/<box>/box.yaml --mode ranked \
  --no-bundle --out artifacts/<box>-ranked
```

A `pool:` block on an honor scenario is a validation error. What the engine
does with it:

- On the first claim the engine reserves a pool name derived from the
  competition ID and lineup entry, then provisions the private dispenser
  from that entry's template. The reservation survives restarts and lets the
  engine recover a provision whose response was interrupted. Reuse requires
  the same template.
- **End** releases claimed VMs, waits for active provisioning to finish,
  destroys the competition's managed clones, and deletes the managed pools.
  The engine retains pins and release requests until the portal confirms
  teardown. Pools created by older releases keep their stored ownership
  information. If an older pool is pinned by more than one entry, resolve
  the ambiguous ownership before attempting destructive cleanup.
- **Admin pool viewing & overrides (Web UI and API):** On a draft or live
  competition's **Boxes & pool** tab (`/admin/competitions/<id>/boxes`, or
  `GET /admin/api/competitions/<id>/pool`), admins can inspect each lineup
  entry's pool code, pool name, ownership (`Auto-provisioned` vs `External —
  kept on End`), template VMID, access method, live counts, and individual
  portal VMs. From the **Pool configuration & selection** card (or
  `POST /admin/api/competitions/<id>/pool`), admins can:
  - **Pin an existing workshop portal pool** (`mode=pin` / `pool_code`): marks
    the pin external (`owned=0`). The pool must match the entry's ranked
    template and be exclusive to that entry. End releases the competition's
    claims and retains the operator's pool.
  - **Override provisioning parameters** (`mode=override`): overrides
    `template_vm_id`, `template_vm_access_method`, credentials, `vm_count`,
    `guac_link_ttl_seconds`, or `group` for that competition/scenario without
    editing `pools.yaml` (and optionally resets back to scenario defaults via
    `mode=reset_override`);
  - **Clear a pinned pool** (`mode=clear` or empty `pool_code`) so the next
    pre-deploy or claim provisions a fresh dedicated pool. Previous
    allocations remain assigned to their teams and the old managed pool
    stays recorded for End-time cleanup.
- **Pre-deploy** (the competition page's *Pre-deploy boxes* card) warms the
  pool ahead of the joins. In a multi-box competition it warms **every lineup
  entry** under its own managed pool name. The card reports progress for
  each entry alongside the combined totals. It can only work with something to clone from: a
  pin the portal still lists, or the scenario's `pool:` block. With neither,
  the admin console flags the competition row, the card states the reason, and
  the click is refused before any job starts — the card clears itself on the
  next poll once the scenario or the engine's pools file is fixed. A pin whose
  pool the portal no longer lists is not a dead end: the next pre-deploy or
  join re-clones one from the scenario's template (audit
  `competition_pool_stale`). Pressing the button again while a pre-deploy is
  running means **more boxes**, not a restart: the card's count grows (2 then
  2 shows 4 heating) and the extra pair is served in its own turn.
- **One global deployment ceiling.** Whatever the number of live competitions,
  the engine asks the portal for at most 20 boxes at a time
  (`HUITZILOPOCHTLI_MAX_DEPLOY_VMS`) — clones requested and not yet ready,
  summed over every pool. Everything above that waits its turn, in the order
  the requests were made, and is invisible to admins: the card keeps counting
  boxes that will arrive, without a queue to watch. The portal itself runs one
  provision job at a time, so this also removes the "a provision job is
  already running" failures from the engine's log. Nothing about the queue
  survives a restart, and nothing needs to: a live competition's deficit is
  re-derived from the portal's live counts on the next tick.
- **Seat sizing.** `vm_count` is the pool's pre-provisioned size. A claim that
  finds every seat spoken waits in `invited` (retry tickets) until one frees —
  a player leaving, a run clock expiring with its post-run access window, or
  the competition ending releases its VM promptly — or until the portal's
  dispenser adds one. Size it to expected concurrency; joining into a
  saturated pool is not an error, but the player sees a wait.
- **Auto-warm.** Independently of pre-deploy, the engine keeps a buffer of
  **2 unclaimed, available boxes** in each live competition's pool (the
  sweeper checks every tick; a successful claim fires an immediate refill).
  When the buffer drops below target — two players claim, or a box is
  released/expired — the engine asks the portal for exactly the deficit via
  `POST /api/admin/redeploy` (audit event `competition_autowarm`). Topping up
  is asynchronous on the portal, so refill requests are rate-limited
  (`HUITZILOPOCHTLI_AUTOWARM_TARGET`, default 2, `0` disables;
  `HUITZILOPOCHTLI_AUTOWARM=0` turns the feature off). Auto-warm only tops up
  an already-pinned pool; it never provisions a fresh pool, and an ended
  competition's pool is still torn down normally.

### 3.2 Pre-bound joins (no terminal, no code)

The engine sends the portal the one-time join code. When a player opens
an engine VM link, the engine verifies their player session and calls
Workshop's `POST /api/open/<uid>` to mint a Guacamole session. Workshop runs `huitz join --code <code>` in the guest
through the QEMU guest agent. The run clock starts at that bind, not at clone.
A failed join shows the error, the VM link, a link back, and the fallback code.

```bash
# engine.env
HUITZILOPOCHTLI_WORKSHOP_SECRET=<hex>
# portal .env
HUITZ_PREBIND_SECRET=<hex>
PUBLIC_URL=https://<portal-host>          # if players reach the portal by another name
HUITZ_BIN=/usr/local/bin/huitz            # if huitz is not there
```

`engine/deploy/install.sh` writes `engine.env` only on a fresh install; add
these by hand and restart the unit (and the portal). With only the engine side
set, the portal rejects the prebind and the engine falls back to an audited
plain claim; with only the portal side set, nothing changes.

- **The portal's Proxmox token needs `VM.GuestAgent.Unrestricted`** (the
  provisioning token usually has `Audit` only). Without it the on-open join
  fails with a 403 and the VM comes back `joined: false`; grant it (a small
  `HuitzAgentExec` role works) or add it to the portal's custom role.
- **Windows boxes have no `huitz` shim.** The portal runs
  `python C:\ProgramData\huitzilopochtli\agent.pyz join --code <code>` for
  `rdp` pools (`HUITZ_WIN_PYTHON` / `HUITZ_WIN_AGENT`); the join enables the
  `HuitzilopochtliAgent` task, shipped registered but disabled. That command
  only works from an **elevated** shell — the install dir holding the box key
  is sealed to SYSTEM + Administrators, and a UAC-filtered PowerShell is not
  in it — so a Windows player does not join by typing: the ranked install
  ships a **Join Competition Box** Desktop item
  (`packaging/huitz-join-win.pyw`) that opens a code prompt and raises the one
  UAC prompt the bind needs. It imports `agent.join` out of the installed
  `agent.pyz`, so there is no second join implementation to keep honest.
  `boxbuilder verify` fails the box's seal gate when either half is missing
  (`join.launcher`).
- **Prebind fires on *open*, never on claim.** The join command runs inside
  the guest only when the player opens their VM link. A claimed box nobody
  opens — headless `ssh`-method boxes whose Guacamole session has nothing to
  show are the usual case — sits bound-to-nobody indefinitely. Nothing is
  broken: the player's page carries the code, and `huitz join --code <code>`
  run any way the operator can reach the box completes the same bind.
- **`guest-exec` is a hard dependency of prebind.** A hypervisor whose QEMU
  guest agent API does not implement `guest-exec` (stripped or shimmed PVE
  installs answer 501) fails every prebind, Windows included, and no amount
  of portal config fixes it — treat terminal fallback as the primary flow
  there, and note that prebind is not the security boundary: the code is
  one-time, per-player, and rotates.
- **A ranked pool template is only sealed AFTER its plant step.** An
  install-only template (agent placed, `boxbuilder plant` skipped) binds,
  scores, and accrues SLA perfectly while every vulnerable-state check passes
  vacuously — there is nothing for players to harden, and several scenarios'
  "is absent" checks silently award points. Verify plant evidence exists on
  the box (a named planted user/file per `nakon.json` config) before
  `seal-prepare`, and re-verify the installed `manifest.signed.json` carries
  THIS scenario's `scenario_name` — a template sealed with the wrong
  manifest rejects every player bind with 409 "built for a different
  scenario".
- **Some forensics evidence is adversary-authored.** In scenarios whose
  adversary actions plant or overwrite evidence (Broadneck: the
  `mailchute` forward in `/home/postmaster/.forward` replaces a benign
  seeded forwarder only when the replay action fires), an early answer that
  reads the on-disk artifact is scored against the rubric's post-event truth.
  Brief players that forensics may need a re-check later in the run, and
  prefer answering after the run's midpoint.
- **A big Windows rubric takes minutes for its first score.** A 90-check
  Windows scenario runs each check as a PowerShell invocation, so the first
  scored check-in can land 3-5 minutes after `huitz join` says "the ranked
  agent is starting". A freshly bound Windows box that shows no score yet is
  not broken — watch the engine until the first check-in arrives before
  calling a template dead; a 90-second wait proves nothing.
- **`--competition` is what makes a pool template installable.** A plain
  `install --mode ranked` uploads the scenario record and demands the
  engine's admin token; pool templates carry no token (`--competition`),
  because the engine already serves the box folder and every player binds
  with `huitz join`. Missing the flag fails the install *after* plant and
  compile have succeeded, which looks like a plant problem.

### 3.3 Optional per-team Proxmox networks

A competition can optionally isolate each team onto its own dynamically created
Proxmox network (**Separate Proxmox network per team** on `/admin/competitions/new`,
`"separate_team_networks": true` on `POST /admin/api/competitions` and
`POST /admin/api/operations/deploy`, or toggleable on a draft's Settings tab).
All boxes in a team's multi-box lineup share that team's single network; networks
are torn down automatically when a team is removed or the competition ends.

- **Portal-first, engine fallback.** The engine probes `GET /api/admin/capabilities`
  on the workshop portal. If the portal advertises `team_networks: true`, network
  creation, VM attachment (`POST /api/claim` with `"network"`), and teardown
  (`POST/DELETE /api/admin/networks`) run through the portal so the engine never
  needs Proxmox credentials. When the portal does not support it (HTTP 404/405),
  the engine falls back to its direct Proxmox VE SDN client
  (`engine/proxmox_networks.py`).
- **Admin dashboard key-access indicator.** `/admin` (and
  `GET /admin/api/proxmox/access`) reports whether the workshop portal supports
  team networks or whether the configured Proxmox API token
  (`HUITZILOPOCHTLI_PROXMOX_*` in `engine.env`) has the required privileges —
  `SDN.Audit`, `SDN.Allocate`, `SDN.Use` on `/sdn/zones/<zone>` plus `VM.Audit`
  and `VM.Config.Network` on `/vms` — and whether `HUITZILOPOCHTLI_PROXMOX_SDN_ZONE`
  exists. Starting or deploying a competition with `separate_team_networks`
  enabled is refused if neither backend has access.
- **VM NIC target.** The engine-direct fallback defaults to attaching `net1`
  (`HUITZILOPOCHTLI_TEAM_NETWORK_NIC=net1`) so `net0` remains intact for workshop
  portal Guacamole connections and engine check-ins; set
  `HUITZILOPOCHTLI_TEAM_NETWORK_NIC=net0` only when your SDN zone routes back to
  both Guacamole and the engine. VLAN/VXLAN/QinQ SDN zones automatically allocate
  unused tags from `HUITZILOPOCHTLI_PROXMOX_SDN_TAG_START..END`, and
  `HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_CIDR` optionally carves per-team subnets.

## 4. Player join flow

**One competition at a time.** A slot is reserved per browser (`huitz_player`
cookie), and a live display name cannot be reused elsewhere. The run dashboard
lives at `/c/<slug>/me`. While the seat is active, `/` also shows the dashboard.
Older portal links to `/c/<slug>/join/success` open the same dashboard.

1. Open `/c/<slug>`, click **Join**, and enter a display name.
2. The engine reserves your seat and takes you directly to your dashboard.
   VM setup continues in the background.
3. The VM panel updates as your box becomes ready. Click **Open my VM** to
   connect in a new tab. Failed claims retry automatically, and **Retry VM setup**
   starts an attempt on demand. An unjoined VM can be replaced with **Replace VM**.
4. The portal runs the join command when the VM opens, if prebind is available.
   For a manual join, the dashboard shows the shared code and the Linux and
   Windows instructions. The engine starts the seat's clock on the first bind.

The VM link opens a fresh Guacamole session each time for browsers signed in
to the seat. Teammates can use the team invite to sign in on another device.

**A seat is a team.** Each teammate gets an individual browser session and
shares the team's boxes, score, clock and team controls. Removing a teammate
revokes their browser sessions and replaces the invite link. Manually rotating
the link signs all teammates out. They can rejoin through the fresh link under
their existing handles. The captain can recover the seat using the private
recovery code from the dashboard or from an authenticated organizer. The
upgrade replaces older shared browser credentials. An organizer can issue
recovery codes to existing captains from the Teams tab. A browser that already
holds a Guacamole session remains subject to the portal's session lifetime.

**Multi-box competitions.** Steps 1–2 happen once per seat. Steps 3–4 happen
**per lineup entry**, tracked by entry
cards on the run page (*"N of M boxes joined"*). The **same join code**
works on every box — each box self-identifies with its enrolled scenario
and the engine routes the bind to that entry's slot; a box outside the
lineup is refused with the existing 409. The seat's clock starts on the
**first** bind (one team clock for the whole lineup, fixed duration, no
pause) and the code burns only once the last entry is bound. The board sums
the seat across its boxes; a multi row carries the per-box breakdown.

**Leaving is a forfeit.** **Leave competition** releases the seat's VM(s) —
every still-bound box of a lineup —, removes the
slot and its score from the board, clears the player cookie, and frees the
player to join another competition. It cannot be undone. ("The board" is the
competition page. `GET /leaderboard?scenario=…` is the scenario's historical
view: it lists every score ever submitted, and a forfeited box simply stops
checking in — rows age out by silence, they are not deleted.)

**Scripted players.** The join POST answers 303 to `/c/<slug>/me` with the
`huitz_player` cookie. Configure the HTTP client to store and replay that cookie
when following the redirect or querying claim status.

## 5. Admin and engine ops

Test agents can use the [admin MCP bridge](admin_mcp/README.md) for the full
engine admin tool catalog and for engine-managed deployment and teardown.


Disqualification (§7.1) is a board exclusion, not an eviction: the
disqualified player keeps their VM and their full clock, keeps checking
in (told via the box report banner and their pages), and their score is
simply absent from the board; only Remove releases the box and frees the
seat, and Reinstate walks a disqualified run back onto the board.
Console `/admin` (competitions, counts, audit), `/admin/competitions/<id>`
(start/end/pause/resume/close joins/rerun, roster, reissue, disqualify/reinstate/remove, CSV; ended
competitions add **Remove**), `/admin/audit` (every admin and system action,
newest first: engine-local time, actor plus the address it came from, action,
the competition/player it touched, and the logged detail; query strings
`?competition=<slug or id>` and `?limit=<n>` (default 200, max 1000,
clamped). A filtered view searches the newest 2000 entries -- `list_audit()`
reads a bounded window of the append-only table -- and the page says which
window it searched). API: `/admin/api/competitions` and `/admin/players/<id>`;
CSRF applies to session forms only. A sweeper
(`$HUITZILOPOCHTLI_SWEEP_INTERVAL_S`, 15s) retries failed claims, rotates
expiring codes, and cleans ended pools. Engine install, upgrade, and
backup/restore are in `engine/deploy/README.md`.

## After the event: team debrief reports

`python3 -m debrief --db <engine.db> --out <dir>` produces one PDF per
team from the ended competition's store -- scores, check verdicts,
uptime, incidents, and an optional model-written coaching note (`debrief/README.md`).

## AD scenarios: build order that actually works

Meridian and Harborline are domain-controller scenarios, and three things must
be true before the plant runs or the template is worthless:

1. **Set the local Administrator password first.** `Install-ADDSForest` refuses
   to promote while the built-in Administrator password is blank
   ("Verification of prerequisites for Domain Controller promotion failed").
   The base image ships it blank, so run `net user Administrator "<pw>"` before
   promoting.
2. **Promote, then wait for real DC health.** The promotion reboots and the AD
   PowerShell cmdlets only work once AD Web Services is up. Gate on all three:
   `Get-ADDomain` returns the expected DNSRoot, `Get-Service NTDS` is Running,
   and `C:\Windows\NTDS\ntds.dit` exists. Checking only for a substring like
   "DOMAIN=" is not a gate — PowerShell echoes the failing command line, so the
   marker matches its own error text.
3. **Plant only on a healthy DC, and require every `ad-*` step to pass.** With
   ADWS down, all 13 (Meridian) / 18 (Harborline) domain steps fail with
   "Unable to find a default server with Active Directory Web Services
   running" while the theme steps still succeed — a template that looks built
   and has no domain vulnerabilities at all.

Two consequences worth knowing:

- **After promotion, the local `sysadmin` account stops authenticating.**
  The local Administrator becomes the domain Administrator; SSH and
  `boxbuilder install` must use `Administrator` with the password set in step 1
  (re-set `sysadmin`'s password afterwards so players can still log in).
- **A correctly-promoted DC template clones fine.** A healthy clone comes up
  with the domain DNS name, NTDS and ADWS running, and the planted AD accounts
  present. If a DC clone looks domain-less, suspect the promotion gating in
  step 2, not clone detection.
