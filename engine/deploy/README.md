# Engine deployment

Build a versioned bundle on the dev host (from a git checkout — stamping
fails hard rather than shipping an unattributable "unknown" build, P2 #24):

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

**v1.4.1 opt-ins (lab/range-only when TLS is not configured):** before
restarting, `install.sh` checks `engine.env`. A non-loopback bind without both
`HUITZILOPOCHTLI_TLS_CERT` and `HUITZILOPOCHTLI_TLS_KEY` refuses startup unless
`HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1`; a non-loopback `http://` portal URL is
refused unless its exact origin is in
`HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS`. Pass the installer inputs
`HUITZ_ALLOW_PLAINTEXT=1` and/or
`HUITZ_WORKSHOP_ALLOWED_ORIGINS=http://<portal-host>:<port>` on a fresh install
(or edit the existing `engine.env` before an upgrade and rerun). The installer
never enables plaintext by itself.

The installer creates:

- `/opt/huitzilopochtli/engine/{common,engine,deploy,boxes}`
- `/etc/huitzilopochtli/engine.env` (0600)
- `/etc/huitzilopochtli/pools.yaml` (0600) — per-box ranked pool values,
  plus the optional top-level `templates:` verification registry used by the
  engine's `HUITZILOPOCHTLI_TEMPLATE_GATE` (`off|warn|enforce`, default warn)
  checks (see `RANKED_COMPETITION.md` §3.1)
- `/var/lib/huitzilopochtli/engine.db` (0600)
- `/var/backups/huitzilopochtli/`
- `huitzilopochtli-engine.service` + `huitzilopochtli-backup.timer`

The engine parses `boxes/<box>/scenario.yaml` directly. Deployment-specific
pool values live in `pools.yaml`, keyed by scenario name; `HUITZ_POOLS_FILE`
copies a local map into place on install. A box with no entry falls back to
the committed `${VAR}` placeholders.

Generated admin credentials are written to
`/root/huitz-engine-credentials.txt` (0600). Change them in `engine.env` and
restart the service.

### Rotating the admin token (H-08)

```bash
bash /opt/huitzilopochtli/engine/deploy/rotate-admin-token.sh
# or choose the token: HUITZ_ADMIN_TOKEN='<token>' bash .../rotate-admin-token.sh
```

The script generates a new token (16+ chars of `[A-Za-z0-9_-]`), replaces
`HUITZILOPOCHTLI_ADMIN_TOKEN` in `engine.env` and in
`/root/huitz-engine-credentials.txt`, purges outstanding admin sessions (so
browser sessions minted under the old token die immediately, not at their 8h
expiry), restarts the unit drain-safe, and waits for a healthy new process
before printing the new token once. To rotate the admin password instead, edit
`HUITZILOPOCHTLI_ADMIN_PASSWORD` in `engine.env` and `systemctl restart
huitzilopochtli-engine`.

On an upgrade, `install.sh` replaces the bundle, retains `engine.env`, and
restarts the service. It installs system packages when provisioning a fresh
host.

## Reloading a live engine

The installer reports live competitions from `/health` before restarting.
On SIGTERM the engine stops the sweep loop, closes SSE streams, and waits for
dispatched requests and active portal operations. Idle connections add no
drain time. The default drain budget is 5 seconds
(`HUITZILOPOCHTLI_DRAIN_TIMEOUT_S`), within the unit's `TimeoutStopSec=20`.

Scores, clocks, pool pins, claims, and pending releases survive in SQLite and
on the portal. The agent queues and retries check-ins during the restart.
The first sweep runs immediately and resumes pending claim, pause, and
cleanup work. Pool teardown requires a competition End. The admin audit log
records starts and stops that affect live competitions or in-flight work.
A stop with `"drained": false` exhausted its drain budget.

For a manual deploy:

1. Copy `common/`, `engine/` (including `engine/deploy/`), `boxes/`, and
   `build_info.json` together into `/opt/huitzilopochtli/engine/`.
2. Make the tree readable by the `huitz` service account. On the copied tree,
   run `chmod -R u+rwX,go+rX`, then `chmod -R a-w`.
3. Check that the bundle imports before restarting.
   `python3 -B -c "import sys; sys.path.insert(0, '/opt/huitzilopochtli/engine'); import engine.server"`
4. Run `systemctl restart huitzilopochtli-engine`.
5. Check `systemctl is-active huitzilopochtli-engine` and `/health`. Confirm
   that `started_at` advanced and `commit` matches the deployed bundle.

The backup timer runs daily at 03:15 and keeps 14 backups. Run a backup
immediately with `systemctl start huitzilopochtli-backup.service`.
The installer also creates a `pre-redeploy-*.tgz` snapshot of
`/opt/huitzilopochtli` and prints a rollback command if the new build fails.

## TLS, performance, and metrics

- **TLS trust for boxes:** Serve TLS either via a reverse proxy (Caddy/nginx/Cloudflare)
  with a publicly trusted certificate or directly via `HUITZILOPOCHTLI_TLS_CERT` and
  `HUITZILOPOCHTLI_TLS_KEY` in `engine.env`. On a non-loopback plaintext bind the
  engine refuses to start unless `HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1` is explicitly
  set (lab/range only); for a plain HTTP portal origin, list its exact origin in
  `HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS`. For an internal lab CA, set
  `"ca_cert_path": "/path/to/lab-ca.pem"` in `agent_config.json` (or export
  `HUITZILOPOCHTLI_CA_CERT` in the agent service environment); `/enroll`, `/join`,
  and `/checkin` all honour it.
- **Restricting origin access (H-02):** the engine provisions VMs, so anyone who
  can reach the origin port directly bypasses every edge control (WAF, rate
  limits, TLS termination). Two controls, combinable:
  - *Firewall sources:* pass `HUITZ_FIREWALL_SOURCES="203.0.113.10,198.51.100.0/24"`
    (comma-separated IPs/CIDRs, e.g. the edge proxy's addresses) to `install.sh`;
    `configure_firewall` then removes the broad port rule and allows only those
    sources. Without it, the installer warns when a non-loopback bind leaves the
    port open to all sources.
  - *mTLS:* set `HUITZILOPOCHTLI_TLS_CLIENT_CA` (with `TLS_CERT`/`TLS_KEY`) to
    require a client certificate signed by that CA on every connection — only
    the edge proxy can then reach the engine. Loopback health checks need a
    client certificate too; pass curl flags to the installer via
    `HUITZ_CURL_ARGS="--cert /root/edge-client.pem --key /root/edge-client.key"`.
- **Audit log integrity and retention (H-07):** every audit row carries an
  HMAC-SHA256 chain mac over the previous row's mac and its content, so edits,
  insertions, or mid-chain deletions made directly against the database file
  are detectable. `GET /admin/api/audit/verify` (admin-authenticated) recomputes
  the chain and reports broken rows; the engine also warns at startup if the
  chain key changed between runs. The key comes from
  `HUITZILOPOCHTLI_AUDIT_KEY` (generated by the installer on fresh hosts, kept
  outside the database) or, when unset, a generated key stored in the database.
  **Keep the key stable across restarts** — changing it makes existing rows
  verify as broken. Growth is bounded by `HUITZILOPOCHTLI_AUDIT_RETENTION`
  (default 100000 rows; check-ins write one row each): the oldest rows are
  trimmed and each trim leaves a chained `audit_retention_trim` note. The
  append-only triggers still block ordinary UPDATE/DELETE; the trim is the only
  gated exception, inside the store's own transaction. Tail truncation (deleting
  the newest rows) is not detectable without an external anchor. The admin audit
  views filter by competition in SQL over the whole log (no scan-window
  truncation).
- **Log growth (P2 #21):** the engine caps its own request-error output (one
  truncated line per distinct error, at most 30 per minute, disconnects counted
  in metrics but not logged — see `request_errors` in `/admin/api/metrics`).
  The installer also installs `/etc/logrotate.d/huitzilopochtli-engine` when
  logrotate is present, capping file-based logs under
  `/var/log/huitzilopochtli/` at 50M x 7 rotations; the shipped unit logs to
  the journal, which `journald.conf` bounds via `SystemMaxUse=`.
- **Native Ed25519 acceleration (recommended):** Installing `python3-cryptography`
  on the engine host enables the native OpenSSL Ed25519 fast path in
  `common/crypto/signing.py` (falling back transparently to pure-Python Ed25519
  when absent). Confirm the active backend via `GET /admin/api/metrics`.
- **Runtime metrics:** `GET /admin/api/metrics` (admin-authenticated) returns live
  JSON counters for `crypto_backend`, `verify_gate` (in-flight, calls, 503
  saturations, p95 latency), `checkins` (ok/error, p95 latency), `http` (in-flight
  requests, connection sheds, rate-limited requests, SSE subscribers), and
  `live_competitions`.
