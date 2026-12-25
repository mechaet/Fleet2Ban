# Fleet2Ban

Fleet2Ban is a distributed Fail2Ban ban-propagation system. A central orchestrator (`banhub`) stores the fleet-wide union of active bans. A per-server agent (`banprop`) pushes local Fail2Ban bans to the hub and applies remote bans into a dedicated local jail.

When one host bans an attacker, every other host in the fleet drops that address too — without re-applying a server’s own local-only ban, and without letting a hub rule lock out loopback, management, or Tailscale ranges.

## Architecture

```
  peer web-1                         hub                              peer web-2
 ┌─────────────────┐            ┌──────────────┐                 ┌─────────────────┐
 │ fail2ban sshd   │  POST ban  │   banhub     │   GET /v1/bans  │ fail2ban        │
 │  action.d/banhub├───────────►│ FastAPI      │◄────────────────┤  banprop pull   │
 │                 │            │ SQLite       │                 │                 │
 │ banprop daemon  │◄───────────┤ (ip, host)   ├────────────────►│ jail fleet2ban  │
 │  pull / apply   │  union     │  dedup       │   apply remote  │  bantime = -1   │
 └─────────────────┘            └──────────────┘                 └─────────────────┘
```

**banhub** (FastAPI + uvicorn + SQLite)

- `GET /v1/bans` — union of active bans, aggregated by IP
- `POST /v1/bans` — a peer reports a local ban
- `DELETE /v1/bans/{ip}` — per-source unban (`?jail=` removes only that jail); `?global=true` (admin) clears every source
- `GET /v1/peers`, `POST /v1/peers` — registration and heartbeat
- `GET /v1/health` — cheap unauthenticated liveness (`status`, `version`)
- `GET /v1/stats` — authenticated fleet counters (active bans, registered/online peers)
- Admin token routes under `/v1/admin/tokens` for create / list / revoke

Bans are stored keyed by `(ip, source_host, jail)` so two hosts, or two jails on the same host, stay independent. `GET /v1/bans` returns `source_hosts`, `jails`, and `max(expires_at)` so the longest remaining ban wins. Peer-reported infinite bans are capped by `max_ban_ttl`.

**banprop**

- **Push:** Fail2Ban `action.d/banhub.conf` calls `banprop push <ip> <jail> [bantime_or_expires]` on ban and `banprop unban <ip> <jail>` on unban. Polling mode inspects `fail2ban-client status <jail>` when the action is not installed.
- **Pull:** periodically fetches the hub union, drops expired rows, diffs against persisted `applied_remote` state, applies or unapplies deltas, and reconciles against the live `fleet2ban` jail so a Fail2Ban reload cannot leave silent gaps.
- **Loop safety:** remote bans go into `propagate_jail` (default `fleet2ban`) with `bantime = -1`, a real firewall `action = %(action_)s`, and **no** banhub action. `banprop` tracks each remote `expires_at` and runs `fail2ban-client set fleet2ban unbanip <ip>` when the TTL passes or the hub drops the ban.
- **Hub self-protection:** `banprop` resolves the hub hostname/IPs (on sync and periodically) and adds them to the effective `never_ban` set.
- **Self-exclusion:** if `source_hosts` contains only this host, the ban is not applied to the propagate jail.
- **Outage tolerance:** the last-known set stays in force, local TTLs keep expiring, and sync resumes when the hub returns. Startup bootstraps by pulling the full union.

## Requirements

- Python 3.10+
- Fail2Ban on agent hosts
- OpenSSL (self-signed cert generation)
- systemd (for the packaged units)

## Quickstart (lab)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Hub
cat > /tmp/banhub.yaml <<'EOF'
listen_host: 127.0.0.1
listen_port: 8080
database: /tmp/fleet2ban-hub.sqlite
tls_cert: null
tls_key: null
admin_token_file: /tmp/fleet2ban-admin.token
never_ban: [127.0.0.0/8, "::1/128"]
EOF

banhub --config /tmp/banhub.yaml init --admin-token-file /tmp/fleet2ban-admin.token
banhub --config /tmp/banhub.yaml run
```

In another shell, mint a peer token and push a ban:

```bash
banhub --config /tmp/banhub.yaml token create --peer web-1
# copy the "token" field

curl -s http://127.0.0.1:8080/v1/health
curl -s -H "Authorization: Bearer $PEER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ip":"203.0.113.10","jail":"sshd","source_host":"web-1","banned_at":"2026-12-25T00:00:00Z","expires_at":"2026-12-26T00:00:00Z"}' \
  http://127.0.0.1:8080/v1/bans
```

## Scripted installation

Both installers are idempotent: they keep an existing config file, reuse an existing venv, and only generate a TLS cert or admin token when those files are missing.

### Hub node

```bash
sudo ./scripts/install-hub.sh \
  --listen-host 0.0.0.0 \
  --listen-port 8443 \
  --self-signed \
  --san banhub.example.internal \
  --never-ban 10.0.0.0/8
```

Useful flags:

| Flag | Meaning |
| --- | --- |
| `--tls-cert` / `--tls-key` | Use certificates from an external cert manager |
| `--san NAME` | Extra self-signed SAN hostname or IP (repeatable). The installer also adds the hub hostname and local IPs. |
| `--no-tls` | Lab-only HTTP listener |
| `--never-ban CIDR` | Extra protected range (repeatable) |
| `--no-start` | Write files without enabling the unit |
| `--prefix` / `--config-dir` / `--data-dir` | Override install paths |

The installer:

1. Creates the `fleet2ban` system user
2. Installs the package into `/opt/fleet2ban/venv`
3. Writes `/etc/fleet2ban/banhub.yaml`
4. Generates an admin token at `/etc/fleet2ban/admin.token`
5. Optionally generates `/etc/fleet2ban/tls/{cert,key}.pem`
6. Enables and starts `banhub.service`

Mint a peer token on the hub:

```bash
sudo /opt/fleet2ban/venv/bin/banhub --config /etc/fleet2ban/banhub.yaml \
  token create --peer web-1
```

### Peer node

```bash
# Preferred: token from a file, environment, or stdin — not argv.
sudo ./scripts/install-agent.sh \
  --hub-url https://banhub.example.internal:8443 \
  --token-file /root/web-1.token \
  --host-id web-1 \
  --mode action \
  --ca-bundle /etc/fleet2ban/tls/hub-ca.pem \
  --never-ban 10.0.0.0/8 \
  --local-jail sshd
```

`--mode action` installs `action.d/banhub.conf`. Attach it to the jails you want propagated, and always pass the real jail name:

```ini
[sshd]
enabled = true
action  = %(action_)s
          banhub[name=%(__name__)s]
```

Do **not** attach `banhub` to the `fleet2ban` jail. That jail is installed automatically with `bantime = -1` and a firewall action (`%(action_)s`) so propagated bans actually drop traffic.

### Fail2Ban restart behavior

`action.d/banhub.conf` sets:

- `norestored = 1` — bans restored from the Fail2Ban database after a restart are **not** pushed to the hub again with a fresh duration. The same flag can also skip `actionunban` for those restored tickets, so a manual Fail2Ban unban of a ban that existed *before* the restart may not notify the hub. In that case run `banprop unban <ip> <jail>` or an admin global unban (`DELETE /v1/bans/{ip}?global=true`). Verify this sequence on a real host after upgrading.
- `actionflush = true` — stopping or flushing a jail runs a no-op instead of `actionunban` for every active ticket, so a Fail2Ban restart does not withdraw the fleet-wide ban set. Local source-jail firewall rules are still managed by Fail2Ban; `banprop` keeps applying the last-known remote set and re-syncs when the hub is reachable.

`--mode poll` skips the action file. The agent then polls `fail2ban-client status` for `local_jails` (or every jail except `fleet2ban`).

For a hub self-signed certificate, copy the hub cert to each peer and pass `--ca-bundle`, or use `--tls-insecure` only in a lab.

### Uninstall

```bash
sudo ./scripts/uninstall.sh              # stop services, keep config & data
sudo ./scripts/uninstall.sh --purge      # also remove config, data, logs, user
sudo ./scripts/uninstall.sh --hub-only
sudo ./scripts/uninstall.sh --agent-only
```

## Manual installation

```bash
sudo useradd --system --home /var/lib/fleet2ban --shell /usr/sbin/nologin fleet2ban
sudo mkdir -p /opt/fleet2ban /etc/fleet2ban/tls /var/lib/fleet2ban /var/log/fleet2ban
sudo python3 -m venv /opt/fleet2ban/venv
sudo /opt/fleet2ban/venv/bin/pip install .

sudo cp config/banhub.example.yaml /etc/fleet2ban/banhub.yaml
sudo /opt/fleet2ban/venv/bin/banhub gen-cert \
  --cert /etc/fleet2ban/tls/cert.pem --key /etc/fleet2ban/tls/key.pem
sudo /opt/fleet2ban/venv/bin/banhub --config /etc/fleet2ban/banhub.yaml init
sudo cp deploy/systemd/banhub.service /etc/systemd/system/
sudo systemctl enable banhub
sudo systemctl restart banhub
```

On each peer:

```bash
sudo cp config/banprop.example.yaml /etc/fleet2ban/banprop.yaml
# edit hub_url, token, host_id, never_ban, ca_bundle
sudo cp deploy/fail2ban/filter.d/fleet2ban.conf /etc/fail2ban/filter.d/
sudo cp deploy/fail2ban/jail.d/fleet2ban.conf /etc/fail2ban/jail.d/
sudo cp deploy/fail2ban/action.d/banhub.conf /etc/fail2ban/action.d/
sudo touch /var/log/fleet2ban/propagate.log
sudo fail2ban-client reload
sudo cp deploy/systemd/banprop.service /etc/systemd/system/
sudo systemctl enable banprop
sudo systemctl restart banprop
```

## Upgrading

Re-run the installers (or pull the new package and configs) and restart both daemons. `systemctl enable --now` does **not** restart an already-running unit, so upgrades must `restart`:

```bash
sudo systemctl restart banhub
sudo systemctl restart banprop
sudo fail2ban-client reload
```

Upgrade checklist:

1. Restart `banhub` and `banprop` so the new binaries and configs are loaded.
2. If the hub still uses an old self-signed certificate without the real hostname/IP SANs, regenerate it (`banhub gen-cert --san <hostname> --san <ip>`) and copy the new cert to peers as `ca_bundle`.
3. Change any bare `banhub` jail entries to `banhub[name=%(__name__)s]` so the hub records the real jail name.
4. On a live test host, ban a documentation address such as `203.0.113.10` in a source jail and confirm the firewall rule appears (`fail2ban-client status fleet2ban` on a second peer, plus `nft list ruleset` / `iptables -L`). Then generate real traffic from a second safe host and confirm it is blocked. Use a documentation prefix, never a production client IP.

## Peer tokens: provision and revoke

Tokens are stored as SHA-256 hashes. Comparison walks every active token with `hmac.compare_digest`.

```bash
# create
banhub --config /etc/fleet2ban/banhub.yaml token create --peer web-1

# list (plaintext is never shown again)
banhub --config /etc/fleet2ban/banhub.yaml token list

# revoke by numeric id
banhub --config /etc/fleet2ban/banhub.yaml token revoke 3
```

The same operations are available over the API with the admin Bearer token:

- `POST /v1/admin/tokens` `{"name":"web-1","role":"peer","host_id":"web-1"}`
- `GET /v1/admin/tokens`
- `DELETE /v1/admin/tokens/{id}`

A peer token is bound to its `host_id`. `POST /v1/bans` is rejected if `source_host` does not match the authenticated peer. Global unban (`DELETE /v1/bans/{ip}?global=true`) requires the admin token. A peer `DELETE` removes only that peer’s `(ip, source_host)` row, so one host’s unban or expiry cannot wipe another host’s active ban.

## Action mode vs polling mode

| | Action mode | Polling mode |
| --- | --- | --- |
| Trigger | Fail2Ban runs `banprop push` / `unban` immediately | Agent polls `fail2ban-client status <jail>` |
| Latency | Seconds or less | `poll_interval_seconds` (default 15) |
| Requires | `action.d/banhub.conf` attached to source jails | `mode: poll` and optional `local_jails` |
| Best for | Production fleets | Hosts where action.d cannot be changed |

In both modes the pull loop, TTL expiry, self-exclusion, and `never_ban` checks are identical. Polling never inspects `propagate_jail`, which prevents a feedback loop.

`banprop push` accepts a fail2ban bantime in seconds (`600`, `-1`) or an absolute expiry timestamp.

## TLS and never_ban hardening

**TLS**

- Hub: set `tls_cert` and `tls_key` to files issued by Let’s Encrypt, step-ca, or an internal PKI. If either path is configured but missing, `banhub run` refuses to start (no silent HTTP fallback). `banhub gen-cert --san HOST --san IP` writes a self-signed pair whose SANs include the hub hostname and addresses so peers can verify TLS without `tls_insecure`.
- Agent: TLS verification is on by default. Point `ca_bundle` at the hub CA or self-signed cert. `tls_insecure: true` disables verification and should stay off in production.

**never_ban**

Both hub and agent enforce a hard allowlist on the way in and on the way out:

- Defaults: `127.0.0.0/8`, `::1/128`
- Example configs also protect RFC1918, Tailscale CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`)
- Add peer IPs, admin jump hosts, and monitoring ranges

The hub rejects protected addresses on `POST` and strips them from `GET /v1/bans`. The agent refuses to push or apply them, so a compromised hub or a bad rule cannot ban loopback or management networks.

Additional hub controls:

- Jail names must match `jail_regex` and, if set, `jail_allowlist`
- IPv4/IPv6 addresses are parsed with the stdlib `ipaddress` module
- Per-peer `POST /v1/bans` rate limit (default 60 / 60s)
- Stored-ban cap (default 100000) that evicts from the heaviest reporter first
- Per-peer ban quota (`max_bans_per_peer`) and peer TTL cap (`max_ban_ttl`)
- Request body, `reason`, and metadata size limits; API docs disabled unless `enable_docs: true`

## Inventory rollout

`deploy/inventory.example.yaml` is an Ansible-style inventory with `banhub` and `banprop` host roles and tags (`hub`, `peer`, `web`, `db`, `tls`). A typical play:

1. Run `install-hub.sh` on hosts tagged `banhub`
2. Create one peer token per `fleet2ban_host_id`
3. Run `install-agent.sh` on hosts tagged `banprop`, passing that host’s token, mode, and `never_ban` list
4. Confirm `banprop health` and `GET /v1/health` show the expected online peer count

## CLI reference

```
banhub [--config PATH] init|run|health|gen-cert
banhub [--config PATH] token create|list|revoke
banhub [--config PATH] peer list

banprop [--config PATH] run [--once]
banprop [--config PATH] push <ip> <jail> [bantime_or_expires]
banprop [--config PATH] unban <ip> [jail]
banprop [--config PATH] pull|health|register
```

## Observability and troubleshooting

Both daemons emit structured JSON logs (`event=apply|unapply|push|unban|heartbeat|sync|...`) including IP, jail, and source host(s).

```bash
journalctl -u banhub -f
journalctl -u banprop -f
banhub --config /etc/fleet2ban/banhub.yaml health --insecure
banprop --config /etc/fleet2ban/banprop.yaml health
fail2ban-client status fleet2ban
# Authenticated fleet counters:
curl -sk -H "Authorization: Bearer $ADMIN_TOKEN" https://127.0.0.1:8443/v1/stats
```

| Symptom | What to check |
| --- | --- |
| Peer stays offline | Token, `host_id`, TLS (`ca_bundle` / clock), hub `peer_online_seconds` |
| Ban not propagating | Source jail action attached? Agent self-exclusion (only one source host)? `never_ban`? |
| Ban never expires | Propagate jail must use `bantime = -1`; `banprop` unbans on `expires_at` |
| Agent applies its own ban | `source_hosts` should be only this host; confirm `host_id` matches the token |
| 429 from hub | Jail is flapping; raise `rate_limit_posts` or fix the jail |
| 403 on POST | Protected IP, or `source_host` does not match the peer token |
| Hub down | Agents keep the last applied set and continue local TTL expiry |

State file: `/var/lib/fleet2ban/banprop-state.json` (`applied_remote`). Delete it only if you also flush the `fleet2ban` jail.

## Development

```bash
pip install -e ".[dev]"
pytest
bash -n scripts/*.sh
# Optional, when fail2ban is installed:
bash scripts/e2e-fail2ban.sh
```

Tests cover multi-source and multi-jail tracking, scoped/mapped IP rejection, TLS SAN verification, fail-closed TLS startup, peer quotas, retry queues, Fail2Ban reload reconciliation, cheap health, size limits, and a live hub with two simulated peers. See `CHANGELOG.md` for the 0.2.0-alpha review fixes.

## Configuration examples

- `config/banhub.example.yaml`
- `config/banprop.example.yaml`
- `deploy/inventory.example.yaml`
- `deploy/systemd/banhub.service`, `deploy/systemd/banprop.service`
- `deploy/fail2ban/action.d/banhub.conf`
- `deploy/fail2ban/jail.d/fleet2ban.conf`
