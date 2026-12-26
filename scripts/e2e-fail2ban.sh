#!/usr/bin/env bash
# Parse Fleet2Ban fail2ban configs with a real fail2ban install.
# Verifies jail/action syntax, norestored, actionflush, and that the
# propagate jail uses a firewall action without the banhub push action.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"' EXIT

if ! command -v fail2ban-client >/dev/null 2>&1; then
  echo "fail2ban-client is not installed" >&2
  exit 1
fi

mkdir -p "${WORKDIR}/fail2ban/"{action.d,filter.d,jail.d} "${WORKDIR}/log"
cp -a /etc/fail2ban/action.d/. "${WORKDIR}/fail2ban/action.d/"
cp -a /etc/fail2ban/filter.d/. "${WORKDIR}/fail2ban/filter.d/"
if [[ -f /etc/fail2ban/fail2ban.conf ]]; then
  cp /etc/fail2ban/fail2ban.conf "${WORKDIR}/fail2ban/fail2ban.conf"
fi
if [[ -f /etc/fail2ban/jail.conf ]]; then
  cp /etc/fail2ban/jail.conf "${WORKDIR}/fail2ban/jail.conf"
fi
if [[ -f /etc/fail2ban/paths-common.conf ]]; then
  cp /etc/fail2ban/paths-common.conf "${WORKDIR}/fail2ban/paths-common.conf"
fi
if [[ -f /etc/fail2ban/paths-debian.conf ]]; then
  cp /etc/fail2ban/paths-debian.conf "${WORKDIR}/fail2ban/paths-debian.conf"
fi
if [[ -d /etc/fail2ban/paths-overrides.local ]]; then
  true
fi
if [[ -d /etc/fail2ban/fail2ban.d ]]; then
  mkdir -p "${WORKDIR}/fail2ban/fail2ban.d"
  cp -a /etc/fail2ban/fail2ban.d/. "${WORKDIR}/fail2ban/fail2ban.d/"
fi

install -m 0644 "${ROOT}/deploy/fail2ban/action.d/banhub.conf" "${WORKDIR}/fail2ban/action.d/banhub.conf"
install -m 0644 "${ROOT}/deploy/fail2ban/filter.d/fleet2ban.conf" "${WORKDIR}/fail2ban/filter.d/fleet2ban.conf"
install -m 0644 "${ROOT}/deploy/fail2ban/jail.d/fleet2ban.conf" "${WORKDIR}/fail2ban/jail.d/fleet2ban.conf"
touch "${WORKDIR}/log/propagate.log"

cat > "${WORKDIR}/fail2ban/jail.local" <<EOF
[DEFAULT]
backend = polling
dbfile = ${WORKDIR}/fail2ban.sqlite3

[fleet2ban]
enabled  = true
logpath  = ${WORKDIR}/log/propagate.log
EOF

echo "==> fail2ban-client -t"
fail2ban-client -t -c "${WORKDIR}/fail2ban"

python3 - <<PY
from pathlib import Path
action = Path("${ROOT}/deploy/fail2ban/action.d/banhub.conf").read_text()
jail = Path("${ROOT}/deploy/fail2ban/jail.d/fleet2ban.conf").read_text()
filt = Path("${ROOT}/deploy/fail2ban/filter.d/fleet2ban.conf").read_text()
assert "failregex = ^fleet2ban-never-match-this-line <HOST>$" in filt
assert "<HOST>" in filt
assert "norestored = 1" in action
assert "actionflush = true" in action
assert "banhub[name=%(__name__)s]" in action
assert "banaction = %(banaction_allports)s" in jail
assert "%(action_)s" in jail
action_lines = [line for line in jail.splitlines() if line.strip().startswith("action")]
assert action_lines and all("banhub" not in line for line in action_lines)
print("config assertions passed")
PY

echo "e2e fail2ban config check complete"
