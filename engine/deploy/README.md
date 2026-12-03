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

`install.sh` refuses to run while `/health` reports a live competition; set
`HUITZ_DEPLOY_FORCE=1` only for an explicit emergency. A mid-run code swap can
orphan End-time pool cleanup. The refusal names the live competitions
(`/health` carries a bounded `live_competitions` list alongside the `live`
count); it is engine-wide on purpose — any live run can be orphaned, not just
the one being touched.

Generated admin credentials are written to
`/root/huitz-engine-credentials.txt` (0600). Change them in `engine.env` and
restart the service.

`install.sh` is idempotent for code-only upgrades: it re-copies the bundle,
keeps an existing `engine.env`, and restarts the unit.

To upgrade a running engine: build a new tarball, extract to `/tmp`, copy
`common/` and `engine/` into `/opt/huitzilopochtli/engine/`, copy
`engine/deploy/` to `/opt/huitzilopochtli/engine/deploy/`, then
`systemctl restart huitzilopochtli-engine`. **The service runs as `huitz`, not
root, and the tree is read-only to everyone** — a file the tarball happens to
carry as `0600`/`0400` (a brand-new module straight out of a checkout is the
usual case) makes the unit fail with `PermissionError: [Errno 13]` on import.
After copying, `chmod -R u+rwX,go+rX` the copied trees and then `chmod -R a-w`
to restore the read-only posture, and confirm the new module is world-readable
before restarting. Check `systemctl is-active` *and* `/health` afterwards: the
unit reports `activating` while `Restart=on-failure` retries a failed import. The bundle carries a stamped
`build_info.json` at its root — copy it to `/opt/huitzilopochtli/engine/`
alongside `common/` so the admin dashboard (`/admin`, `GET /admin/api/build`)
can report the exact deployed commit. A git-based deploy writes its own
`build_info.json` from the pulled checkout (`{"commit": "<full sha>",
"built_at": "<UTC ISO>", "source": "git"}`).

Backups run daily at 03:15 and keep 14. Run one now with
`systemctl start huitzilopochtli-backup.service`.
