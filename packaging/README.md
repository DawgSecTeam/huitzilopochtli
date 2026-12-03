# Packaging

Turns the already-built `agent/` + `common/` packages into a
deployable artifact for a scored box, plus the init-system glue and
reset tooling. See architecture.md §17 for the authoritative spec this
implements.

Nothing under `agent/`, `common/`, `engine/`, or `authoring/` is
modified by anything in this directory.

## Install layout (on the box)

Per §17, a restricted install dir (default `/opt/.huitzilopochtli/`)
holds:

```
/opt/.huitzilopochtli/
  agent.pyz                    # built by build_zipapp.py; agent/+common/ only
  agent_config.json            # §9.7 on-box config (mode, paths, interval)
  manifest.signed.json         # compiled + signed by authoring/compile.py
  authoring_public_key.b64     # verifies manifest.signed.json's signature
  .score.dat                   # honor mode only -- local scoring rubric,
                               # obfuscated (common/rubric_codec.py), 0600
  identity.json                # ranked mode only -- box_id + Ed25519 keys, 0600
  report.html                  # written by the agent on each run/check-in
  report.json                  # written by the agent -- machine-readable
                               # snapshot of the same grade (agent/snapshot.py),
                               # the data source for the `huitz` terminal CLI
                               # (agent/cli.py; see CLI.md)
  score_state.json             # written by the agent -- previous run's total,
                               # used to detect score changes for the
                               # gain-chime/penalty-alarm notifications
                               # (agent/notify.py)
```

## The `huitz` terminal console

boxbuilder's install step also places a world-readable copy of the agent
zipapp at `/usr/local/bin/huitz` (`install -m 755`; a copy rather than a
symlink because the sealed install dir is 0700 and would block non-root
traversal). It serves the CLI verbs — `huitz score`, `huitz watch`,
`huitz forensics`, `sudo huitz grade` — documented in
[`CLI.md`](../CLI.md). The reading commands work as any user: they read the
mirrored `report.json` (every real user's `Documents/huitzilopochtli/` --
see sync-report.sh below), never the sealed dir. On a hand-rolled
install, add the shim yourself:

```
install -m 755 /opt/.huitzilopochtli/agent.pyz /usr/local/bin/huitz
```

sync-report.sh (below) mirrors `report.json` alongside `report.html`; if it
is missing, the CLI reports "no grade found" with the paths it searched.
Windows boxes have no shim — `py C:\ProgramData\huitzilopochtli\agent.pyz
score` — and the scheduled-task wrapper mirrors `report.json` to
`C:\Users\Public\Documents\huitzilopochtli` instead. `huitz join` is the one
verb a player genuinely cannot improvise there, so it ships as a Desktop
click instead; see **The Windows joiner** below.

## The Windows joiner (ranked boxes)

`huitz-join-win.pyw` is the graphical twin of `huitz join`. boxbuilder's
Windows install step places it in the install dir, copies it to
`C:\Users\Public\Documents\huitzilopochtli\`, and puts a
**Join Competition Box** shortcut on the Public Desktop pointing at
`pythonw.exe <that copy>`. Double-clicking it opens a code prompt; entering
the one-time code binds the box and starts the agent.

Why a click rather than a command: joining needs the *elevated* token — the
install dir is sealed to SYSTEM + Administrators (that is where the box's
private key is created), and the agent is a SYSTEM scheduled task. A
UAC-filtered PowerShell is not in that group, so `python
C:\ProgramData\huitzilopochtli\agent.pyz join` fails with access denied even
though the command is correct, and `huitz join` itself fails because there is
no shim. The launcher runs unelevated just long enough to raise one UAC
prompt, then re-runs itself elevated — and the relaunch carries only a
`--elevated` flag, never the code itself. It contains no scoring logic: the `.pyw` imports `agent.join` out of the
installed `agent.pyz`, so the terminal path and the window cannot drift.
`agent/join.py` stays the single source of truth.

Two rules keep it honest:

- The Public tree is user-writable, so the copy is sealed
  `SYSTEM:F Administrators:F *S-1-5-32-545:RX` (players may read and run it,
  never edit it) and the installer refuses to write through a reparse point,
  exactly like the report mirror in `huitz-agent-task.ps1`.
- The install dir itself is *not* loosened for Users: the launcher lives in
  the Public mirror dir, and the elevated instance reaches the sealed files.

If the box's Python has no tkinter (or consent is refused), the launcher
falls back to a message box that prints the elevated terminal command instead
of a form. `boxbuilder verify` checks the launcher + Desktop item exist on a
ranked Windows box (`join.launcher`) — without them that box has no join path.

boxbuilder also plants a **first-login banner** at
`/etc/update-motd.d/90-huitzilopochtli` (POSIX only — Windows has no motd
mechanism): scenario-themed text telling a player what to do on their first
shell, introducing the `huitz` commands above. It is generated by
`artifacts.motd_script()` and placed 0755 like the init units; reinstalls
overwrite it, and deleting the file removes the banner.

**Hidden + sealed, not a security boundary.** The dir is dot-prefixed
(invisible to bare `ls /opt` and file managers), `boxbuilder`'s install
step seals it 0700 root:root after placing files, and the honor-mode
rubric lands as an obfuscated 0600 dotfile so `cat`/`grep` drive-bys
don't hand over the answer key. That is all deliberate friction against
casual discovery, *not* real secrecy: the agent and its XOR key sit in
the same dir, and anyone with root (or the patience to read `agent.pyz`)
can recover everything. Ranked mode is the actual fix -- the rubric
never leaves the engine.

## Score-change notifications (sounds + desktop toasts)

After each run, the agent diffs the new total against
`score_state.json`. On a change it plays the points-gained chime or the
penalty alarm and raises a desktop notification on the box's graphical
session (`agent/notify.py`; the sounds it embeds are documented in
`agent/sounds.CREDIT.md`). The report page shows the same change as a
transient up/down banner. Notes:

- The **first run after install or `rearm.py` has no baseline and stays
  silent** by design -- a fresh box is never greeted by the penalty alarm.
- The sound is played through the box's own PulseAudio/ALSA stack, so it
  is audible at the VM console; a VNC session (x11vnc) does **not**
  carry audio -- remote users get the visual notification + banner only.
  That is a limit of the delivery protocol, not a bug.
- On **Windows** the agent runs as a SYSTEM task in session 0, which has no
  audio endpoint and no shell: the chime and toast are skipped rather than
  attempted, so there is nothing to hear or fix there. `report.html` carries
  the same change banner either way.
- Set `"notifications": false` in `agent_config.json` to silence the
  sound/toast (the report banner is unaffected).

`authoring_public_key.b64` (base64-encoded Ed25519 public key) is emitted
by `authoring/compile.py` alongside the manifest, and lets the agent
verify the manifest wasn't tampered with in transit/at rest (§7, §16).
It is public and does not need to be protected like `identity.json`.

The **identity file is kept separate and locked down (mode 0600)**:
it holds the box's private Ed25519 key, which must never leave the
box and should not be group/world readable. `agent/identity.py`
already creates it with 0600 permissions, and the install dir itself
is sealed 0700 root:root (see above), which covers it for non-root
accounts; just make sure ownership doesn't undermine that (e.g. don't
run the agent as a user other than root).

Honor mode does not use `identity.json` at all (no network, no
engine) -- only `.score.dat` is needed locally, per
`agent/__main__.py`'s `_run_honor`.

## Alpine caveat

Minimal Alpine images ship **without a Python interpreter at all**.
Box provisioning for Alpine/musl targets must run:

```
apk add python3
```

before the agent (or either init script below) can start. This is
also why the zipapp -- not a compiled PyInstaller/Nuitka binary -- is
the default artifact: a binary built against glibc will not run on
Alpine's musl libc, whereas the pure-stdlib `.pyz` runs anywhere a
`python3` is present (Debian, Fedora, Alpine alike).

## Build

From the repo root, on a dev/build machine (not the box):

```
python3 packaging/build_zipapp.py
```

This writes `dist/agent.pyz` (the root `.gitignore` ignores `*.pyz`
and `dist/`). Pass an explicit output path as the only CLI argument to
override:

```
python3 packaging/build_zipapp.py /tmp/agent.pyz
```

The build copies only the `agent/` and `common/` package directories
into a temp dir and hands them to Python's stdlib `zipapp` module with
`main="agent.__main__:main"`. `engine/` and `authoring/` are never
copied in, so the artifact can't accidentally pull in PyYAML (an
authoring-only dependency) or ship server-side code to a box.

## Compile a scenario (author machine, separate from this directory)

Use the existing `authoring/compile.py` `compile_scenario(...)` to
produce `manifest.signed.json` (+ `rubric.json` for honor mode, or
`engine_record.json` for ranked — a cache seed; the ranked engine parses the
committed `boxes/` sources itself) from a scenario YAML. That output is
what gets copied into `/opt/.huitzilopochtli/` alongside the `.pyz`
below (the rubric first passing through `common/rubric_codec.py` --
`boxbuilder` does this for you) -- see that module's docstring for
details.

## Install (on the box)

1. Build the zipapp (above) and copy `agent.pyz` to
   `/opt/.huitzilopochtli/agent.pyz` (create the dir first; seal it
   0700 root:root once all files are in -- `boxbuilder`'s install step
   does this automatically).
2. Copy the compiled `manifest.signed.json` and `authoring_public_key.b64`
   to `/opt/.huitzilopochtli/`. For honor mode, place the rubric as
   `.score.dat`: either obfuscate it (`common/rubric_codec.py`) the way
   boxbuilder does, or leave it plain JSON -- the agent sniffs the content
   and accepts both.
3. Write `/opt/.huitzilopochtli/agent_config.json` (§9.7 shape):

   ```json
   {
     "mode": "honor",
     "manifest_path": "/opt/.huitzilopochtli/manifest.signed.json",
     "authoring_public_key_path": "/opt/.huitzilopochtli/authoring_public_key.b64",
     "rubric_path": "/opt/.huitzilopochtli/.score.dat",
     "identity_path": null,
     "report_path": "/opt/.huitzilopochtli/report.html",
     "checkin_interval_s": null
   }
   ```

   (For ranked mode: `"mode": "ranked"`, `"rubric_path": null`,
   `"identity_path": "/opt/.huitzilopochtli/identity.json"`, and a real
   `checkin_interval_s`.) `boxbuilder` also writes `"engine_url"` into the
   ranked config so the joiner has an address before the manifest is read;
   the agent takes the **signed manifest's** `engine_url` as authoritative and
   ignores the key silently, so its presence is not a misconfiguration.

   `authoring_public_key_path` is **required**: if omitted, the agent
   refuses to run (fails closed). Development fixtures may opt out with
   `"allow_unsigned_manifest": true`, which is explicit and logged loudly;
   never use it for a real box.

4. Install the init unit for the box's init system:

   - **systemd:**
     ```
     cp packaging/huitzilopochtli-agent.service /etc/systemd/system/
     systemctl daemon-reload
     systemctl enable --now huitzilopochtli-agent
     ```
     For **honor mode**, also install the paired timer so the report
     re-checks periodically instead of staying a single install-time
     snapshot forever (honor mode's agent process runs once and exits;
     `Restart=on-failure` does not restart it on a clean exit):
     ```
     cp packaging/huitzilopochtli-agent.timer /etc/systemd/system/
     systemctl daemon-reload
     systemctl enable --now huitzilopochtli-agent.timer
     ```
     `boxbuilder`'s own SSH provider does this automatically (see
     `install_init()` in `boxbuilder/providers/ssh.py`) -- this manual step
     is only needed for a hand-rolled install.
   - **OpenRC (Alpine):**
     ```
     apk add python3   # if not already present -- see caveat above
     cp packaging/huitzilopochtli-agent.openrc /etc/init.d/huitzilopochtli-agent
     chmod +x /etc/init.d/huitzilopochtli-agent
     rc-update add huitzilopochtli-agent default
     rc-service huitzilopochtli-agent start
     ```
   - **Windows:** place the same file set under `C:\ProgramData\
     huitzilopochtli\` (paths in `agent_config.json` switch to that dir;
     `boxbuilder` does this via `artifacts.install_dir_for("windows")`),
     seal the dir with `icacls <dir> /inheritance:r /grant:r
     "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"`, then upload and run
     `packaging/huitzilopochtli-agent-win.ps1` -- it registers the
     `HuitzilopochtliAgent` scheduled task (SYSTEM, at startup + every
     5 minutes; that cadence is the honor-mode re-grade timer) pointing
     at `packaging/huitz-agent-task.ps1`, which runs the agent and mirrors
     `report.html` to `C:\Users\Public\Documents\huitzilopochtli` (the
     Windows analog of the ExecStartPost + sync-report.sh pairing; the
     report shortcut targets that copy). Python 3 must be on PATH
     (`PrependPath=1` from the python.org installer during template prep).
     Also upload and run `packaging/huitz-hardening-win.ps1` once: it kills
     the Edge first-run wizard, the Shutdown Event Tracker + Server Manager
     logon modals, and the python advertised-shortcut MSI self-repair trap.
     A ranked install (`--competition`, or any `--mode ranked`) runs that
     installer with `-Ranked` and uploads `huitz-join-win.pyw` alongside it,
     which is what gives the player a way to join at all -- see **The Windows
     joiner** above.
     The task script also
     needs the agent run once by hand after placement or the first grade
     waits for the next 5-minute tick.
     A SYSTEM task discards its console, and in ranked mode the task never
     returns from the agent call at all (the check-in loop is long-lived), so
     the task script appends the agent's output to
     `C:\ProgramData\huitzilopochtli\agent.log` (capped at 2 MB, one
     `.1` rotation). That file is the record a bound-but-not-scoring box is
     diagnosed from: `collection took Ns`, enrollment retries, the plain-HTTP
     notice. Ranked runs also stay `Status: Running` with last result
     `0x41301` for their whole life -- that is the instance a long-lived loop
     leaves behind, not a stalled run. A loop that never confirms a check-in
     within 15 minutes exits instead of sitting there, which is what lets the
     next 5-minute trigger start a clean one.

5. Export the configured VM as `.ova`/`.qcow2` for distribution (§17).

Both unit files work for either mode without modification -- the
mode is selected entirely by `agent_config.json`. See the comments in
each unit file for the honor-vs-ranked `Restart=`/backgrounding
tradeoffs.

## Re-arm / reset (take-home replay)

To let a take-home box be replayed without a full redeploy:

```
python3 packaging/rearm.py /opt/.huitzilopochtli
```

By default this deletes the cached report (`report_path` from
`agent_config.json`), the `report.json` snapshot, the score baseline
(`score_state.json`, so the replayed session starts silent instead of
announcing a fake score change), and the per-user Documents/Desktop report
mirrors, leaving box identity and sequence number untouched -- appropriate
for "let me retake this scenario" without re-enrolling as a new box. Pass
`--reset-identity` to additionally delete the ranked-mode identity file,
its transport queue (including `.queue.fail`/`.queue.dead`), the
`.directives` execution record, and the `.enrolled` marker. That forces a
brand-new box identity (new `box_id` + Ed25519 keypair, `last_seq` back to
0) on the next ranked run -- see the comment in `rearm.py` for why that's
opt-in rather than the default.
