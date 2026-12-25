#!/usr/bin/env bash
# Stop Fleet2Ban services and remove installed files.
# By default configuration and data are kept; pass --purge to delete them.
set -euo pipefail

PREFIX="/opt/fleet2ban"
CONFIG_DIR="/etc/fleet2ban"
DATA_DIR="/var/lib/fleet2ban"
LOG_DIR="/var/log/fleet2ban"
PURGE=0
REMOVE_HUB=1
REMOVE_AGENT=1

usage() {
  cat <<'EOF'
Usage: uninstall.sh [options]

  --purge            Also remove /etc/fleet2ban, data, logs, and the fleet2ban user
  --keep-config      Keep configuration and data (default)
  --hub-only         Only uninstall banhub
  --agent-only       Only uninstall banprop
  --prefix DIR       Install prefix (default: /opt/fleet2ban)
  --config-dir DIR   Config directory (default: /etc/fleet2ban)
  --data-dir DIR     Data directory (default: /var/lib/fleet2ban)
  -h, --help         Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge) PURGE=1; shift ;;
    --keep-config) PURGE=0; shift ;;
    --hub-only) REMOVE_AGENT=0; shift ;;
    --agent-only) REMOVE_HUB=0; shift ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --config-dir) CONFIG_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "uninstall.sh must run as root" >&2
  exit 1
fi

stop_unit() {
  local unit="$1"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "${unit}" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${unit}"
  fi
}

if [[ "${REMOVE_HUB}" -eq 1 ]]; then
  echo "==> stopping banhub"
  stop_unit banhub.service
fi

if [[ "${REMOVE_AGENT}" -eq 1 ]]; then
  echo "==> stopping banprop"
  stop_unit banprop.service
  rm -f /etc/fail2ban/action.d/banhub.conf
  rm -f /etc/fail2ban/jail.d/fleet2ban.conf
  rm -f /etc/fail2ban/filter.d/fleet2ban.conf
  if command -v fail2ban-client >/dev/null 2>&1; then
    fail2ban-client reload >/dev/null 2>&1 || true
  fi
  if [[ -L /usr/local/bin/banprop ]]; then
    rm -f /usr/local/bin/banprop
  fi
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi

# Remove the venv only when both roles are being removed, or when the remaining
# role is not installed. A shared prefix is used when hub and agent coexist.
if [[ "${REMOVE_HUB}" -eq 1 && "${REMOVE_AGENT}" -eq 1 ]]; then
  echo "==> removing ${PREFIX}"
  rm -rf "${PREFIX}"
elif [[ "${REMOVE_HUB}" -eq 1 && ! -f /etc/systemd/system/banprop.service ]]; then
  echo "==> removing ${PREFIX}"
  rm -rf "${PREFIX}"
elif [[ "${REMOVE_AGENT}" -eq 1 && ! -f /etc/systemd/system/banhub.service ]]; then
  echo "==> removing ${PREFIX}"
  rm -rf "${PREFIX}"
else
  echo "==> keeping ${PREFIX} because the other Fleet2Ban role is still installed"
fi

if [[ "${PURGE}" -eq 1 ]]; then
  echo "==> purging configuration, data, and logs"
  if [[ "${REMOVE_HUB}" -eq 1 ]]; then
    rm -f "${CONFIG_DIR}/banhub.yaml" "${CONFIG_DIR}/admin.token"
  fi
  if [[ "${REMOVE_AGENT}" -eq 1 ]]; then
    rm -f "${CONFIG_DIR}/banprop.yaml"
  fi
  if [[ "${REMOVE_HUB}" -eq 1 && "${REMOVE_AGENT}" -eq 1 ]]; then
    rm -rf "${CONFIG_DIR}" "${DATA_DIR}" "${LOG_DIR}"
    if id -u fleet2ban >/dev/null 2>&1; then
      userdel fleet2ban >/dev/null 2>&1 || true
    fi
  fi
else
  echo "==> keeping configuration in ${CONFIG_DIR} and data in ${DATA_DIR}"
  echo "    re-run with --purge to delete them"
fi

echo "Uninstall complete."
