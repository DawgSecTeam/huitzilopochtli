# Engine deployment

Build a versioned bundle on the dev host:

```bash
python3 packaging/build_engine_bundle.py dist/huitzilopochtli-engine.tar.gz
```

On an Ubuntu/Debian engine host, as root:

```bash
mkdir -p /tmp/huitz-bundle
tar xzf huitzilopochtli-engine.tar.gz -C /tmp/huitz-bundle
# Installer inputs: the admin password to create and the URL the portal's VMs
# reach the engine on. Supply them from the environment; never commit them.
HUITZ_ADMIN_PASSWORD="$HUITZILOPOCHTLI_ADMIN_PASSWORD" \
HUITZ_PUBLIC_URL="$HUITZILOPOCHTLI_PUBLIC_URL" \
  bash /tmp/huitz-bundle/engine/deploy/install.sh
```

`install.sh` reads the short `HUITZ_*` names and writes them out as the
`HUITZILOPOCHTLI_*` keys of `engine.env` (`HUITZ_ADMIN_PASSWORD` →
`HUITZILOPOCHTLI_ADMIN_PASSWORD`, `HUITZ_PUBLIC_URL` →
`HUITZILOPOCHTLI_PUBLIC_URL`; see `engine.env.example` for the full set). If
`HUITZ_ADMIN_PASSWORD` is unset a random one is generated and written to the
credentials file below; `HUITZ_PUBLIC_URL` defaults to a loopback URL, so set
it whenever players reach the engine over the network.

The installer creates:

- `/opt/huitzilopochtli/engine/{common,engine,deploy,boxes}`
- `/etc/huitzilopochtli/engine.env` (0600)
- `/etc/huitzilopochtli/pools.yaml` (0600) — per-box ranked pool values
- `/var/lib/huitzilopochtli/engine.db` (0600)
- `/var/backups/huitzilopochtli/`
- `huitzilopochtli-engine.service` + `huitzilopochtli-backup.timer`

The engine parses `boxes/<box>/scenario.yaml` directly. Deployment-specific
pool values live in `pools.yaml`, keyed by scenario name; `HUITZ_POOLS_FILE`
copies a local map into place on install. A box with no entry falls back to
the committed `${VAR}` placeholders.

Deploying over a live field is supported. `install.sh` reads `/health` and
*names* the live competitions instead of refusing them: a stop ends the process
by draining — the sweep loop stops, live SSE pages are closed, requests already
being served get to finish (budget:
`HUITZILOPOCHTLI_DRAIN_TIMEOUT_S`, default 5 s, inside the unit's
`TimeoutStopSec=20`) — and only then is the port released. Everything a live
competition needs is in SQLite and on the portal, not in the process, so
scores, run clocks, pool pins, claims and the pending release queue all carry
across the restart. **A reload never tears anything down**: pool cleanup happens
only on an explicit End, and the sweep retries it if it was mid-flight.
See [Reloading a live engine](#reloading-a-live-engine).

Generated admin credentials are written to
`/root/huitz-engine-credentials.txt` (0600). Change them in `engine.env` and
restart the service.

`install.sh` is idempotent for code-only upgrades: it re-copies the bundle,
keeps an existing `engine.env`, and restarts the unit. On an upgrade it does
**not** run `apt-get` — pulling 31 pending upgrades (3 of them python/glibc)
while a field is live would swap the interpreter under the running engine. Run
the package step yourself when provisioning a fresh host.

## Reloading a live engine

`systemctl restart huitzilopochtli-engine` is the reload. It is safe with
competitions running, and the steps below are what make it safe — read them if
you are doing the swap by hand instead of with `install.sh`:

1. Copy the **whole** tree — `common/`, `engine/`, `engine/deploy/`, `boxes/`
   and `build_info.json` together. Never single files: the engine loads every
   one of its modules at start, so a partial copy is the one way to hand a
   running process a mix of old and new code (this has produced a production
   `AttributeError` before).
2. Fix the modes before restarting: `chmod -R u+rwX,go+rX` the copied trees,
   then `chmod -R a-w` to restore the read-only posture. **The service runs as
   `huitz`, not root, and the tree is read-only to everyone** — a file the
   tarball happens to carry as `0600`/`0400` (a brand-new module straight out of
   a checkout is the usual case) makes the unit fail with
   `PermissionError: [Errno 13]` on import.
3. Prove it imports *before* touching the service:
   `python3 -B -c "import sys; sys.path.insert(0, '/opt/huitzilopochtli/engine'); import engine.server"`.
   A failure here means stop and fix the bundle; the live engine is still
   running the old code and nothing has been lost.
4. `systemctl restart` it — not `start`, and not `enable --now`, which is a
   no-op on an already-active unit and leaves the **old process serving the new
   tree**, the worst of both.
5. Check `systemctl is-active` *and* `/health` afterwards. The unit reports
   `activating` while `Restart=on-failure` retries a failed import, and
   `/health` answers `started_at` (the process start time) and `commit`, so
   `install.sh` waits for a *newer* process rather than merely a live one. The
   bundle carries a stamped `build_info.json` at its root — copy it to
   `/opt/huitzilopochtli/engine/` alongside `common/` so the admin dashboard
   (`/admin`, `GET /admin/api/build`) can report the exact deployed commit. A
   git-based deploy writes its own `build_info.json` from the pulled checkout
   (`{"commit": "<full sha>", "built_at": "<UTC ISO>", "source": "git"}`).

What a reload does cost: the port is closed for the restart (well under a
second — the engine binds before it syncs `boxes/`, so arrivals wait in the
kernel's accept queue instead of getting `ECONNREFUSED`), and anything still
running when the drain budget expires is cut. Both are survivable by design:
the box agent queues and retries bundles (architecture.md §9.5), and a cut
claim, release or cleanup is resumed from stored state by the next sweep —
which now runs immediately at start rather than after a whole interval. The one
long thing a reload should not cut is an End-time teardown or a pause/resume cut
in progress; those hold a portal operation the drain waits for, and both are
retried if it runs out of time. Only *work* is waited for — a dispatched request
or a portal call — never an open connection: `ThreadingHTTPServer` keeps a thread
per connection and an idle socket parks in `readline()` for its whole timeout, so
counting connections would make every reload behind a proxy wait out its budget on
clients that sent nothing. A stop that found work still running, or any
competition live, writes `engine_start` / `engine_stop` to the audit log (and
the console's **Audit** page) with the live list and whether the drain settled —
`"drained": false` means something was cut and the next sweep is picking it up.
A quiet start or stop is not logged: the audit log records what happened to the
field, not service noise.

Backups run daily at 03:15 and keep 14. Run one now with
`systemctl start huitzilopochtli-backup.service`. `install.sh` also snapshots
`/opt/huitzilopochtli` to `pre-redeploy-*.tgz` before it overwrites the tree, and
prints the one-command rollback if the new build does not come back.
