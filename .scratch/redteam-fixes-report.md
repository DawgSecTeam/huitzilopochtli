# Red-team fixes report

Branch: `fix/redteam-20261211` (not pushed; `main` untouched). Base: `01c36f5`. `.scratch/` is untracked and not committed.
Target commit from the red-team report: `7754115`.

## Commits on this branch

```
249d9b4 Make claims, recovery, and schedule-end lifecycle race-safe
e79e891 Bound regex, request parsing, and portal client work
5d3c805 Persist canonical agent check-ins and lifecycle audits
c0dc959 Respect global provisioning budget
df52e18 Harden agent secrets and engine deployment
```

`git diff --stat 01c36f5..249d9b4` — 54 files changed, 3709 insertions(+), 303 deletions(-).

## Final validation (HEAD 249d9b4)

- Full unit suite: `.scratch/venv/bin/python -m pytest -q tests/unit` → `1634 passed, 1 skipped in 67.79s` (exit 0; skip `tests/unit/test_review_hardening.py:318: needs root`).
- Focused red-team regressions: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_request_*.py tests/unit/test_redteam_persistence_*.py tests/unit/test_redteam_claims_regressions.py` → `147 passed in 4.94s` (exit 0).
- Full integration suite: `.scratch/venv/bin/python -m pytest -q tests/integration` → `156 passed, 1 skipped in 207.25s` (exit 0; skip `tests/integration/test_admin_mcp.py:21: could not import 'mcp'`).
- `git diff --check 01c36f5..249d9b4` → no output, exit 0.

## Status table

| ID | Status | Summary |
|----|--------|---------|
| H-01 | Fixed | 8 KiB UTF-8 regex haystack cap + compile-time nested-quantifier rejection |
| H-02 | Partially fixed | CSRF now pins to configured `PUBLIC_URL` and rejects `Origin: null`; origin network exposure behind Cloudflare is an operator/deployment action (not engine code) |
| H-03 | Fixed | Canonical bundle verified, stored, and evaluated identically; `checkins.sig` persisted |
| H-04 | Fixed | Strict bounded JSON; `RecursionError` becomes 400; admin handlers catch `Exception` |
| H-05 | Fixed | Tables created before migrations, deferred indexes after; legacy DB upgrade tests |
| H-06 | Fixed | `normalize_name` imported from `store_records`; team_members rebuild covered |
| H-07 | Partially fixed | enroll/checkin/token/join audits with actor + remote_addr; retention/pruning and per-row HMAC chain NOT added |
| H-08 | Partially fixed | install.sh generates/provisions `ADMIN_TOKEN` on new and existing installs; rotating live sandbox/prod tokens is operational (not performed here) |
| P0 #4 | Fixed | Lone surrogates rejected in JSON, form text, and name/handle validators |
| P0 #5 | Fixed | CSRF compares bytes/str safely (array/lone-surrogate input → normal 403) |
| P0 #6 | Fixed (engine) | See H-02 |
| P0 #7 | Fixed | Upgrade paths plus missing-column healing and startup warning for missing tables |
| P0 #8 | Fixed | Dead redeem tickets cleared, ready-without-URL derives URL, expired reservations reclaimed |
| P0 #9 | Partially fixed | See H-08 |
| P1 #10 | Partially fixed | Audit completeness/attribution added; retention/pruning not implemented |
| P1 #11 | Partially fixed | Append-only audit triggers + persisted check-in signature; per-row HMAC chain not implemented |
| P1 #12 | Fixed | Name TOCTOU, dq/reinstate CAS, idempotent end, schedule-end CAS, reissue consistency, reclaim CAS |
| P1 #13 | Fixed (engine) | Action-keyed buckets, `X-Forwarded-For` only with `HUITZILOPOCHTLI_TRUST_PROXY=1`; `/api/prebind` + `/api/open/<uid>` are portal routes outside this checkout |
| P1 #14 | Fixed (engine) | SSE requires player/admin auth once competitions exist; per-IP cap 4; player stream filtered to its competition; orphan events not sent to filtered subscribers |
| P1 #15 | Fixed | Portal URL allowlist, redirect policy, total deadline, 4 MiB cap, non-dict rejection, 3xx-on-POST error |
| P1 #16 | Fixed | `SERVER_SECRET` ≥32 bytes, generated `ADMIN_TOKEN`, env perms re-tightened, workshop URL https restriction, agent config 0600, token scrub |
| P1 #17 | Fixed | Backup ReadWritePaths, `MemoryMax=2G`, drain/TimeoutStopSec invariant, StartLimit, unit hardening |
| P1 #18 | Partially fixed | `agent_config.json` 0600 + token scrub fixed; hardcoded scenario passwords in public prep flows NOT fixed |
| P1 #19 | Fixed | Time-windowed recovery codes, captain-only team link rotation, 6-char join codes |
| P2 #20 | Partially fixed | MemoryMax/capability/protect/umask/NOFILE/StartLimit added; no `SystemCallFilter` |
| P2 #21 | Not fixed | Log hygiene/structured logs/retention not implemented |
| P2 #22 | Partially fixed | Chunked framing, NaN/Infinity, multipart rejected; header-name/CRLF/ambiguous-slash validation not changed |
| P2 #23 | Partially fixed | Leaderboard uses shared competition ranking; duplicate check_ids and SLA error semantics not changed |
| P2 #24 | Not fixed | build proof/commit stamping not changed |
| P2 #25 | Partially fixed | Missing/invalid `PUBLIC_URL` is a startup error; HSTS/edge trust docs not changed |

Other fixed items from the report's MED list not given a P-number above:
- Cross-competition name TOCTOU (#12).
- Raw portal `claim_error`/URL leakage: public claim status suppresses raw portal URL and `_public_console_link` hides expired records; error text still comes from `claims.record_error` with lone-surrogate tolerance.
- Orphan SSE broadcast (#14).
- Rate-limit `remote_addr` for audit rows: audit rows now carry `remote_addr`, but it is still the socket IP (trusted-proxy client IP is used only for rate-limit bucketing).
- Portal rate-limit exemption for `/api/prebind`, `/api/open/<uid>` remains an external portal-side follow-up (those routes are not in this checkout).

## Per-finding detail

### H-01 — Regex DoS (P0 #1) — FIXED
- Reason: stdlib `re` has no per-match timeout; the fix bounds the work instead of adding a subprocess timeout.
- Files: `common/matchers.py`.
- Change: `_REGEX_HAYSTACK_LIMIT = 8 * 1024` measured in UTF-8 bytes (`surrogatepass`), and `_compile_pattern` parses the pattern with `re._parser` and rejects nested repeats (`MAX_REPEAT`/`MIN_REPEAT`/`POSSESSIVE_REPEAT` inside a repeat) at compile time.
- Tests: `tests/unit/test_redteam_request_matchers.py::test_nested_quantifiers_are_rejected`, `::test_utf8_haystack_over_eight_kib_is_not_evaluated`, `::test_utf8_haystack_at_eight_kib_is_evaluated`, `::test_ordinary_quantifiers_remain_supported`.
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_request_matchers.py` → `9 passed in 0.02s`.
- Residual: no per-match timeout; a trusted linear-looking pattern on a bounded 8 KiB haystack is still evaluated in-process.

### H-02 — Origin/CSRF boundary (P0 #6) — PARTIALLY FIXED
- Reason: engine-side Host-trust bypass is closed. Cloudflare-shared-secret/mTLS/firewall origin gating is network/deployment configuration outside the repository and was not applied to any live host.
- Files: `engine/server.py`, `engine/routes/public.py`, `engine/workshop.py`, integration fixtures setting `HUITZILOPOCHTLI_PUBLIC_URL`.
- Change: `main()` calls `_require_public_url()` and aborts on missing/invalid value; `_same_origin_post()` compares only the canonical configured origin (no Host/bind fallback), treats `Origin: null` as cross-site, and rejects paths/credentials/queries/fragments; `_canonical_origin` accepts surrounding whitespace and default ports.
- Tests: `tests/unit/test_redteam_request_origin.py::test_same_origin_post_compares_with_configured_origin`, `::test_same_origin_post_rejects_null_origin`, `::test_public_url_is_required_before_the_store_is_opened`; rate-limit tests in `tests/unit/test_redteam_request_rate_limit.py`.
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_request_origin.py tests/unit/test_redteam_request_rate_limit.py` → `27 passed in 0.07s`.

### H-03 — Signed vs stored data, persisted signature (P0 #2) — FIXED
- Files: `engine/checkin.py`, `engine/enrollment.py`, `engine/routes/api.py`, `engine/store_boxes.py`, `engine/store_schema.py`, `engine/store_migrations.py`.
- Change: `handle_checkin` canonicalizes the bundle before box lookup and evaluation, stores `canonical_bytes.decode("utf-8")` and `sig=sig`, and writes an audit row; `save_checkin` accepts `sig` with the old four-argument API preserved; `checkins.sig` is in the schema and healed/added on upgrades; join/enroll canonicalize the body before signature verification.
- Tests: `tests/unit/test_redteam_persistence_lifecycle.py::test_http_enroll_checkin_audits_and_canonical_signature_persistence`; `tests/unit/test_redteam_persistence_migrations.py` (check-in schema upgrade).
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_persistence_migrations.py tests/unit/test_redteam_persistence_lifecycle.py` → `15 passed in 1.72s`.

### H-04 — Admin JSON RecursionError (P0 #3) — FIXED
- Files: `engine/server.py`.
- Change: `_strict_json_loads` turns `RecursionError` into `ValueError("JSON nesting is too deep")`, rejects non-finite constants and lone surrogates, and caps depth at 512; `_read_json_body` uses it; admin create API catches `Exception` and returns 400.
- Tests: `tests/integration/test_ranked_protocol_errors.py::test_checkin_deeply_nested_raw_is_400_not_500`, `::test_enroll_deeply_nested_body_is_400_not_500` (message updated to `malformed JSON body`).
- Proof: full integration run `156 passed, 1 skipped in 207.25s`, covering both deeply nested tests in `tests/integration/test_ranked_protocol_errors.py`.

### H-05 — Upgrade crash, index before migration (P0 #7) — FIXED
- Files: `engine/store.py`, `engine/store_schema.py`, `engine/store_migrations.py`.
- Change: schema statements are split into table statements and deferred statements; `Store.__init__` creates tables, runs `_migrate_schema()`, then executes deferred indexes/triggers; missing columns are healed from the current schema; opening an existing database missing expected tables prints a warning.
- Tests: `tests/unit/test_redteam_persistence_migrations.py::test_redteam_persistence_old_boxes_recovers_deferred_indexes`, `::test_redteam_persistence_old_scores_backfill_without_duplicate_column`, `::test_redteam_persistence_startup_warning_only_for_existing_partial_db`.

### H-06 — Missing `normalize_name` (P0 #7) — FIXED
- Files: `engine/store_migrations.py` (import from `engine.store_records`), `engine/store.py` (re-export from `store_records`).
- Tests: `tests/unit/test_redteam_persistence_migrations.py::test_redteam_persistence_name_normalizer_is_shared`, `::test_redteam_persistence_old_team_members_rebuild_uses_name_normalizer`.

### H-07 — Agent lifecycle audit (P1 #10) — PARTIALLY FIXED
- Files: `engine/enrollment.py`, `engine/checkin.py`, `engine/routes/api.py`, `engine/routes/admin.py`, `engine/routes/public.py`, `engine/store.py`.
- Change: enrollment, check-in, token issuance, and join audit rows now include actor/competition/player/remote_addr where known; `list_audit(competition_id=...)` filters in SQL instead of scanning the newest 2000 rows. Audit rows are protected by append-only update/delete triggers in the schema.
- Tests: `tests/unit/test_redteam_persistence_lifecycle.py::test_http_admin_token_issue_audit_success_and_failure`, `::test_http_enroll_checkin_audits_and_canonical_signature_persistence`, `::test_http_join_audits_include_attribution_and_remote_addr`, `::test_audit_log_is_append_only_and_competition_filterable`.
- Not fixed: retention/pruning of audit rows; per-row HMAC chain; `remote_addr` is still the socket IP rather than the trusted-proxy client IP.
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_persistence_lifecycle.py` (included in 15-passed command above).

### H-08 — Admin token config/deployment (P0 #9) — PARTIALLY FIXED
- Files: `engine/deploy/install.sh`, tests `tests/unit/test_engine_install_script.py`.
- Change: new installs generate `HUITZILOPOCHTLI_ADMIN_TOKEN`; existing installs missing the key get a generated token appended and recorded in the root-only credentials file; `engine.env` is chmod 600/chown root on every install. The engine still accepts the header token (as on sandbox).
- Not fixed here: rotating the live sandbox/prod tokens is an operational action requiring access to those hosts (not run from this checkout).
- Tests: `tests/unit/test_engine_install_script.py`; also `tests/unit/test_deploy_guard.py`.
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_deploy_guard.py tests/unit/test_engine_install_script.py tests/unit/test_agent_1_0_runtime.py tests/unit/test_boxbuilder_artifacts.py tests/unit/test_redteam_request_drain.py` → `63 passed in 0.16s`.

### P0 #4 — Lone surrogates — FIXED
- Files: `engine/server.py`, `engine/routes/public.py`, `engine/claims.py`, `engine/workshop.py`.
- Change: `_strict_json_loads` rejects lone surrogates in strings and object keys; public form reads go through `_form_text`, which drops lone-surrogate values; name/handle validators reject lone surrogates; console/open URL validation rejects control characters and lone surrogates.
- Tests: `tests/unit/test_redteam_request_surrogates.py` (5 tests), `tests/unit/test_redteam_claims_regressions.py::test_member_handle_rejects_lone_surrogates`, `::test_display_name_rejects_lone_surrogates`, `::test_console_link_encodes_a_lone_surrogate_scenario`.
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_request_surrogates.py` → `5 passed in 0.05s`.

### P0 #5 — CSRF / form coercion — FIXED
- Files: `engine/server.py`, `engine/routes/public.py`, `engine/claims.py`.
- Change: server `_check_csrf` compares bytes with `surrogatepass` inside `try/except`; public `_check_claims_csrf` coerces and catches errors; malformed tokens take the normal 403 path instead of closing the connection.
- Tests: `tests/unit/test_redteam_request_surrogates.py::test_server_csrf_handles_lone_surrogate_and_array_tokens`, `::test_public_claims_csrf_rejects_malformed_tokens_without_raising`, `tests/unit/test_redteam_claims_regressions.py::test_check_csrf_accepts_the_normal_hex_token`, `::test_check_csrf_malformed_form_values_fail_without_raising`.

### P0 #8 — Ticket wedge / expired reservations — FIXED
- Files: `engine/claims.py`, `engine/sweeper.py`, `engine/routes/public.py`.
- Change: redeem 404/410 clears the dead ticket; ready-without-URL derives the portal URL; `claim_url_expired()` is enforced on public console links and sweeps; sweeper/reclaim pass the observed URL as CAS; expired reservations are reclaimed.
- Tests: `tests/unit/test_redteam_claims_regressions.py::test_poll_clears_a_dead_redeem_ticket`, `::test_ready_uid_without_url_derives_the_portal_url`, `::test_sweeper_reclaims_an_expired_reservation_before_retry`, `::test_public_console_open_rejects_an_expired_reservation`, `::test_expired_reservation_is_reclaimed_when_starting`.
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_claims_regressions.py` → `45 passed in 1.12s`.

### P1 #11 — Audit tamper evidence — PARTIALLY FIXED
- Files: `engine/store_schema.py`, `engine/store_migrations.py`, `engine/checkin.py`, `engine/store_boxes.py`.
- Change: append-only audit triggers (UPDATE/DELETE abort) created in schema and recreated after legacy audit-log rebuild; check-in signature persisted so stored bundles can be re-verified.
- Not fixed: per-row HMAC chain and retention/pruning.
- Tests: `tests/unit/test_redteam_persistence_migrations.py::test_redteam_persistence_old_audit_log_rebuilds_autoincrement_and_append_only`, `tests/unit/test_redteam_persistence_lifecycle.py::test_audit_log_is_append_only_and_competition_filterable`.

### P1 #12 — Race fixes — FIXED
- Files: `engine/claims.py`, `engine/competition.py`, `engine/sweeper.py`, `engine/leaderboard.py`, `engine/routes/admin.py`, `engine/routes/public.py`, `engine/admin_operations.py`, `engine/store_competitions.py`, `engine/store_players.py`.
- Change: cross-competition name occupancy checked inside the atomic join; `set_player_status(..., expected=...)` CAS for dq/reinstate; `end_competition` idempotent (rowcount guard, single audit); `schedule_end` re-reads inside atomic and matches previous status/schedule; reclaim uses expected-URL CAS; reissue keeps database and portal on the same code; leaderboard shares competition ranking; captain-only team link rotation; time-windowed recovery codes; 6-character join codes.
- Tests: `tests/unit/test_redteam_claims_regressions.py::test_cross_competition_name_occupancy_is_checked_atomically`, `::test_end_is_idempotent_and_stale_schedule_end_cannot_resurrect_it`, `::test_schedule_end_rejects_a_stale_caller_after_another_schedule`, `::test_reissue_requests_keep_database_and_portal_on_the_same_code`, `::test_reclaim_expected_url_leaves_a_concurrent_replacement_intact`, `::test_reclaim_rechecks_expected_url_inside_the_write_transaction`, `::test_simultaneous_reclaims_only_replace_the_expected_url`, `::test_shared_leaderboard_ranks_use_standard_competition_ranking`, `::test_team_link_rotation_requires_the_captain_session`.
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_claims_regressions.py` → `45 passed in 1.12s`.

### P1 #13 — Rate-limit correctness — FIXED (engine side)
- Files: `engine/server.py`, `engine/routes/public.py`.
- Change: `_RateLimiter.allow(ip, action)` keys buckets by `(action, ip)` while keeping one-argument compatibility; `_rate_limited(action)` uses action classes per route; `_client_ip()` trusts `X-Forwarded-For` only when `HUITZILOPOCHTLI_TRUST_PROXY=1` and parses a valid IP, else falls back to the socket address; SSE has its own global and per-IP slots.
- Tests: `tests/unit/test_redteam_request_rate_limit.py` (4 tests).
- Proof: included in the 27-passed H-02 command.
- Not fixed here: `/api/prebind` and `/api/open/<uid>` are Workshop portal routes outside this checkout (external follow-up).

### P1 #14 — SSE hardening — FIXED (engine side)
- Files: `engine/server.py`, `engine/events.py`.
- Change: `/api/events` requires a player session or admin credential once competitions exist, preserves the original anonymous bootstrap stream only when no competitions exist; player streams are restricted to their own competition; per-IP cap of 4; orphan `competition_id=None` events are no longer delivered to filtered competition subscribers.
- Tests: existing `tests/unit/test_events_sse.py` (endpoint streaming, global slot rejection, room for regular requests) passes in the full unit run. No dedicated new regression test for the auth-required branch was added before the convergence cutoff.
- Proof: full unit run `1634 passed, 1 skipped`.

### P1 #15 — Portal client hardening (J6) — FIXED
- Files: `engine/workshop.py`, `engine/routes/public.py`.
- Change: `_validate_base_url` allows only HTTPS/loopback/`portal`/explicitly configured origins and rejects credentials/query/fragment; redirect handler rejects cross-origin redirects, strips Authorization and `X-Huitz-Secret`, and makes every 3xx on POST an HTTP error; `_call` enforces a total wall-clock deadline with a daemon worker; response body capped at 4 MiB; invalid/negative `Content-Length` rejected; non-dict JSON for object APIs rejected; console URLs validated by `valid_console_url`.
- Tests: `tests/unit/test_redteam_request_workshop.py` (21 tests).
- Proof: `.scratch/venv/bin/python -m pytest -q tests/unit/test_redteam_request_workshop.py` → `21 passed in 2.05s`.

### P1 #16 — Secret hygiene — FIXED
- Files: `engine/server.py`, `engine/workshop.py`, `engine/deploy/install.sh`, `agent/config.py`, `agent/runtime.py`, `boxbuilder/artifacts.py`.
- Change: env/stored server secret must be ≥32 bytes; workshop URL must be HTTPS unless loopback/explicitly allowed; `ADMIN_TOKEN` generated and `engine.env` re-tightened by installer; ranked `agent_config.json` mode 0600; consumed enrollment token scrubbed after confirmed check-in.
- Tests: `tests/unit/test_redteam_request_workshop.py::test_unconfigured_non_loopback_http_portal_origin_is_rejected`, `tests/unit/test_engine_install_script.py`, `tests/unit/test_agent_1_0_runtime.py`, `tests/unit/test_boxbuilder_artifacts.py`.
- Proof: 63-passed deployment group above.
- Note: the ≥32-byte server-secret minimum is implemented but has no dedicated unit test.

### P1 #17 — Backup/unit fixes — FIXED
- Files: `engine/deploy/huitzilopochtli-backup.service`, `engine/deploy/huitzilopochtli-engine.service`, `engine/server.py`.
- Change: backup unit `ReadWritePaths` includes `/var/lib/huitzilopochtli`; engine unit gets `MemoryMax=2G`, empty capability sets, kernel/control-group protection, `ProtectProc=invisible`, `UMask=0077`, `LimitNOFILE=4096`, `StartLimitIntervalSec=30s`/`StartLimitBurst=5`, `TimeoutStopFailureMode=terminate`; `drain_timeout_s()` caps overrides at `TimeoutStopSec-3` and warns, with non-finite input falling back to default.
- Tests: `tests/unit/test_redteam_request_drain.py::test_shipped_unit_leaves_room_for_drain_and_teardown`, `::test_drain_override_is_capped_to_the_unit_budget`, `::test_non_finite_drain_override_uses_the_default_with_warning`.
- Proof: included in 63-passed deployment group above.

### P1 #18 — Box-build hardening (K6) — PARTIALLY FIXED
- Fixed: ranked `agent_config.json` is 0600 and the enrollment token is scrubbed after confirmed check-in (commit `df52e18`).
- Not fixed: hardcoded scenario passwords in the public repository prep flows; per-competition secrets or private templates were not implemented.

### P1 #19 — Recovery codes / join codes (L1) — FIXED
- Files: `engine/claims.py`, `engine/competition.py`, `engine/routes/public.py`, `engine/routes/admin.py`.
- Change: seat recovery codes are verified against an explicit 24-hour UTC-day window (`SEAT_RECOVERY_WINDOW_S`); join codes use the 6-character `ABCDEFGHJKMNPQRSTUVWXYZ23456789` alphabet; team link rotation requires the captain session (member sessions get 403 before form processing); admin recover-seat uses the current window and records the audit source.
- Tests: `tests/unit/test_redteam_claims_regressions.py::test_seat_recovery_code_rotates_at_the_window_boundary`, `::test_public_recovery_verifier_expires_the_previous_window`, `::test_admin_recover_seat_uses_the_current_window_and_audit_source`, `::test_join_codes_use_six_character_alphabet_space`, `::test_team_link_rotation_requires_the_captain_session`.

### P2 items 20–25 — status as table above
- #20 service hardening: done in unit file, no `SystemCallFilter`.
- #21 log hygiene: not started.
- #22 parser edges: chunked/transfer-encoding rejected, NaN/Infinity and multipart rejected, signature base64 validated; header-name validation / bare CRLF / ambiguous-slash normalization not changed.
- #23 scoring/reporting: shared competition ranking implemented; duplicate check_id rejection and error/timeout SLA semantics not changed.
- #24 version/build proof: not changed.
- #25 deployment posture: missing/invalid `PUBLIC_URL` is fatal; HSTS/Cloudflare shared-secret documentation not changed.

## Additional fixed MED items
- Claim URL expiry enforced engine-side on public console open and sweeps; raw portal URL no longer exposed in public claim status; expired reservation reclaimed; lone-surrogate-safe claim error recording.
- Cross-competition name TOCTOU closed.
- SSE orphan-event filtering (`engine/events.py`).
- Provisioning queue: oversized request rejection, global budget waiting, transient busy-portal retry, `ProvisionError` handling (commit `c0dc959`, 4 files, 123 insertions, 4 deletions).

## Out of scope / remaining follow-ups
- Cloudflare-to-origin authentication (shared secret or mTLS), private binding/firewall, and live rotation of sandbox/prod admin tokens.
- Portal-side rate-limit exemptions for `/api/prebind` and `/api/open/<uid>` (not in this checkout).
- Audit retention/pruning and per-row HMAC chain.
- Per-competition/private scenario secrets for box builds.
- `SystemCallFilter`, structured logging/retention, header-name validation and bare CRLF rejection, duplicate check_id rejection, build-proof stamping, HSTS/edge documentation.
- No dedicated regression tests were added for: SSE auth-required branch, server-secret minimum length.
