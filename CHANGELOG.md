# Changelog

## 0.2.3-alpha

- The shipped `fleet2ban` filter now uses `failregex = ^fleet2ban-never-match-this-line <HOST>$` so Fail2Ban 1.1.0+ accepts it (it requires a `<HOST>` failure-id group) while still never matching real log lines.
- `scripts/install-agent.sh` validates Fail2Ban with `fail2ban-client -t` before reload and exits without reloading if validation fails, so a bad config cannot tear down running jails.

## 0.2.2-alpha

Follow-up fixes from the 0.2.1-alpha review.

- A jail-less `banprop unban <ip>` now supersedes every queued operation for that IP, including jail-specific pushes waiting on backoff.
- Poll mode marks a failed push as seen once it is queued, so later polls do not refresh the ban expiry. If the local ban lifts during a hub outage, poll mode emits an unban that supersedes the queued push.
- Retry-queue drain stops at the first connection or timeout error instead of walking the rest of the batch.
- Peer quota rejections stay retryable with backoff until the ban's own `expires_at` passes. Validation `400`/`422` and auth/permission `403`/`404` errors are still dropped.
- Cached hub IPs are stored in a separate `hub_ips.json` file so short-lived `banprop push` / `unban` commands never rewrite the daemon state file.

## 0.2.1-alpha

Follow-up fixes from the 0.2.0-alpha review.

- Successful push or unban now drops older queued operations for the same `(ip, jail)`, so a replayed push cannot re-ban an address after it was unbanned.
- Relative ban durations are frozen to an absolute UTC `expires_at` when a push is queued. Expired queued pushes are dropped before replay.
- Retry-queue read-modify-write uses `fcntl.flock`. Each entry has a unique ID; drain re-reads the queue after delivery and removes only the IDs that were sent or permanently dropped.
- Hub IP protection survives DNS failure: empty lookups keep the last known addresses, which are persisted and reloaded on startup.
- Permanent hub rejections (`400`/`403`/`404`/`422` and explicit quota/validation failures) are dropped with a warning. Drain is bounded per tick with retry/backoff metadata.
- Documented that `norestored = 1` may skip `actionunban` for restored tickets after a Fail2Ban restart; use `banprop unban` or an admin global unban.
- Request body limits are enforced while streaming chunks, including requests without `Content-Length`.
- Installers `enable` and `restart` services on upgrade. README adds an Upgrading section with cert SAN, jail action name, and live firewall verification steps.

## 0.2.0-alpha

Security and reliability release addressing the 0.1.0-alpha code review.

### Critical and high

- The propagate jail now installs real firewall rules (`banaction = %(banaction_allports)s`, `action = %(action_)s`) and still omits the `banhub` push action.
- Scoped IPv6 strings containing `%` are rejected. IPv4-mapped IPv6 addresses are unwrapped before `never_ban` checks on both hub and agent.
- Self-signed certificates accept repeatable `--san` values, and `install-hub.sh` adds the hub hostname and IPs. `banhub run` refuses to start when a configured TLS cert or key is missing.
- Hub adds a per-peer ban quota, caps peer ban TTLs (`max_ban_ttl`), and evicts from the heaviest reporter first when the global cap is reached. `banprop` resolves hub addresses into its effective `never_ban` set.
- `banhub.conf` sets `norestored = 1` and a no-op `actionflush` so jail stop/restart does not withdraw every hub ban or re-report restored tickets with a fresh duration.

### Reliability

- Failed `push` / `unban` operations are stored in an atomic on-disk retry queue and drained by the daemon. Poll mode does not mark an IP as seen if the hub push failed.
- Apply/unapply errors are isolated per address so one failure cannot abort a sync before state is saved.
- Every sync reconciles `applied_remote` against the live `fleet2ban` jail ban list and re-applies missing bans after a Fail2Ban reload.
- Bans are stored per `(ip, source_host, jail)` with schema migration from the 0.1.0 `(ip, source_host)` key. Unbanning one jail no longer clears another jail on the same host.
- Source jails must attach `banhub[name=%(__name__)s]` so the real jail name is reported.
- Installers propagate custom `--data-dir` into systemd `ReadWritePaths=` and custom `--config-dir` into units and `banhub.conf`.

### Smaller security items

- `banhub init --quiet` writes the admin token to a `0600` file and prints nothing to stdout.
- `install-agent.sh` accepts `--token-file`, `FLEET2BAN_TOKEN`, stdin, or a prompt; `--token` remains for compatibility and emits a warning.
- Unauthenticated `GET /v1/health` is a cheap liveness probe. Fleet counters moved to authenticated `GET /v1/stats`.
- Request bodies, `reason` strings, and peer metadata have size limits.
- FastAPI `/docs`, `/redoc`, and `/openapi.json` are disabled unless `enable_docs: true`.

## 0.1.0

Initial Fleet2Ban release: `banhub` orchestrator, `banprop` agent, packaging, installers, and tests.
