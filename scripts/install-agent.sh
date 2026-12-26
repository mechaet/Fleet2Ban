#!/usr/bin/env bash
# Idempotent installer for the Fleet2Ban agent (banprop).
# Installs the Python package, writes /etc/fleet2ban/banprop.yaml, installs
# the dedicated fleet2ban jail (and the banhub action in action mode),
# reloads fail2ban, and enables banprop.service.
set -euo pipefail

PREFIX="/opt/fleet2ban"
CONFIG_DIR="/etc/fleet2ban"
DATA_DIR="/var/lib/fleet2ban"
LOG_DIR="/var/log/fleet2ban"
HUB_URL=""
TOKEN=""
TOKEN_FILE=""
HOST_ID=""
MODE="action"
CA_BUNDLE=""
TLS_INSECURE=0
START_SERVICE=1
LOCAL_JAILS=()
NEVER_BAN=()
REPO_ROOT=""

usage() {
  cat <<'EOF'
Usage: install-agent.sh --hub-url URL --host-id ID [options]

  --hub-url URL          banhub base URL (required), e.g. https://hub:8443
  --token-file PATH      read the peer token from a file (preferred)
  --token TOKEN          peer token on the command line (discouraged; visible in ps)
  --host-id ID           unique peer identifier (required)
                         Token may also come from FLEET2BAN_TOKEN, stdin, or a prompt.
  --mode action|poll     push mode (default: action)
  --prefix DIR           Install prefix (default: /opt/fleet2ban)
  --config-dir DIR       Config directory (default: /etc/fleet2ban)
  --data-dir DIR         Data directory (default: /var/lib/fleet2ban)
  --ca-bundle PATH       CA bundle or hub cert used to verify TLS
  --tls-insecure         Disable TLS verification (lab / self-signed only)
  --never-ban CIDR       Extra never_ban entry (repeatable)
  --local-jail NAME      Jail to watch in poll mode (repeatable)
  --no-start             Install files but do not enable/start the service
  --repo DIR             Source tree to install from (default: parent of this script)
  -h, --help             Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hub-url) HUB_URL="$2"; shift 2 ;;
    --token) TOKEN="$2"; echo "warning: --token is visible in process listings; prefer --token-file, FLEET2BAN_TOKEN, or stdin" >&2; shift 2 ;;
    --token-file) TOKEN_FILE="$2"; shift 2 ;;
    --host-id) HOST_ID="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --config-dir) CONFIG_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --ca-bundle) CA_BUNDLE="$2"; shift 2 ;;
    --tls-insecure) TLS_INSECURE=1; shift ;;
    --never-ban) NEVER_BAN+=("$2"); shift 2 ;;
    --local-jail) LOCAL_JAILS+=("$2"); shift 2 ;;
    --no-start) START_SERVICE=0; shift ;;
    --repo) REPO_ROOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "install-agent.sh must run as root" >&2
  exit 1
fi

if [[ -n "${TOKEN_FILE}" ]]; then
  if [[ ! -f "${TOKEN_FILE}" ]]; then
    echo "token file not found: ${TOKEN_FILE}" >&2
    exit 1
  fi
  TOKEN="$(tr -d '\r\n' < "${TOKEN_FILE}")"
elif [[ -z "${TOKEN}" && -n "${FLEET2BAN_TOKEN:-}" ]]; then
  TOKEN="${FLEET2BAN_TOKEN}"
elif [[ -z "${TOKEN}" && ! -t 0 ]]; then
  TOKEN="$(tr -d '\r\n' | head -n 1)"
elif [[ -z "${TOKEN}" && -t 0 ]]; then
  echo -n "Peer token: " >&2
  read -r -s TOKEN
  echo >&2
fi

if [[ -z "${HUB_URL}" || -z "${TOKEN}" || -z "${HOST_ID}" ]]; then
  echo "--hub-url, --host-id, and a peer token (--token-file, FLEET2BAN_TOKEN, stdin, or prompt) are required" >&2
  usage
  exit 2
fi

if [[ "${MODE}" != "action" && "${MODE}" != "poll" ]]; then
  echo "--mode must be action or poll" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${REPO_ROOT}" ]]; then
  REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

if [[ ! -f "${REPO_ROOT}/pyproject.toml" ]]; then
  echo "could not find Fleet2Ban sources at ${REPO_ROOT}" >&2
  exit 1
fi

echo "==> creating directories"
install -d -m 0755 "${PREFIX}"
install -d -m 0750 "${DATA_DIR}" "${LOG_DIR}"
install -d -m 0750 "${CONFIG_DIR}"
install -d -m 0750 "${CONFIG_DIR}/tls"
touch "${LOG_DIR}/propagate.log"
chmod 0640 "${LOG_DIR}/propagate.log"

echo "==> installing Python venv at ${PREFIX}/venv"
if [[ ! -x "${PREFIX}/venv/bin/python" ]]; then
  python3 -m venv "${PREFIX}/venv"
fi
"${PREFIX}/venv/bin/pip" install --upgrade pip >/dev/null
"${PREFIX}/venv/bin/pip" install "${REPO_ROOT}"

# Convenience symlink so action.d can also find banprop on PATH if customized.
if [[ ! -e /usr/local/bin/banprop ]]; then
  ln -s "${PREFIX}/venv/bin/banprop" /usr/local/bin/banprop
fi

echo "==> writing ${CONFIG_DIR}/banprop.yaml"
CONFIG_FILE="${CONFIG_DIR}/banprop.yaml"
if [[ ! -f "${CONFIG_FILE}" ]]; then
  {
    echo "hub_url: ${HUB_URL}"
    echo "token: ${TOKEN}"
    echo "host_id: ${HOST_ID}"
    echo "mode: ${MODE}"
    echo "propagate_jail: fleet2ban"
    echo "local_jails:"
    if [[ ${#LOCAL_JAILS[@]} -eq 0 ]]; then
      echo "  - sshd"
    else
      for jail in "${LOCAL_JAILS[@]}"; do
        echo "  - ${jail}"
      done
    fi
    echo "never_ban:"
    echo "  - 127.0.0.0/8"
    echo "  - ::1/128"
    echo "  - 10.0.0.0/8"
    echo "  - 172.16.0.0/12"
    echo "  - 192.168.0.0/16"
    echo "  - 100.64.0.0/10"
    echo "  - fc00::/7"
    for cidr in "${NEVER_BAN[@]+"${NEVER_BAN[@]}"}"; do
      echo "  - ${cidr}"
    done
    if [[ "${TLS_INSECURE}" -eq 1 ]]; then
      echo "tls_insecure: true"
    else
      echo "tls_insecure: false"
    fi
    if [[ -n "${CA_BUNDLE}" ]]; then
      echo "ca_bundle: ${CA_BUNDLE}"
    else
      echo "ca_bundle: null"
    fi
    echo "pull_interval_seconds: 10"
    echo "poll_interval_seconds: 15"
    echo "heartbeat_interval_seconds: 30"
    echo "expire_interval_seconds: 5"
    echo "state_file: ${DATA_DIR}/banprop-state.json"
    echo "retry_queue_file: ${DATA_DIR}/banprop-state-retry.json"
    echo "hub_resolve_interval_seconds: 60"
    echo "retry_interval_seconds: 5"
    echo "fail2ban_client: fail2ban-client"
    echo "default_bantime: 600"
    echo "request_timeout_seconds: 10"
    echo "log_level: INFO"
  } > "${CONFIG_FILE}"
  chmod 0600 "${CONFIG_FILE}"
else
  echo "    keeping existing ${CONFIG_FILE}"
fi

echo "==> installing fail2ban jail and filter"
if [[ -d /etc/fail2ban ]]; then
  install -d -m 0755 /etc/fail2ban/jail.d /etc/fail2ban/filter.d /etc/fail2ban/action.d
  install -m 0644 "${REPO_ROOT}/deploy/fail2ban/filter.d/fleet2ban.conf" /etc/fail2ban/filter.d/fleet2ban.conf
  install -m 0644 "${REPO_ROOT}/deploy/fail2ban/jail.d/fleet2ban.conf" /etc/fail2ban/jail.d/fleet2ban.conf
  if [[ "${MODE}" == "action" ]]; then
    echo "==> installing banhub action (action mode)"
    ACTION_DST="/etc/fail2ban/action.d/banhub.conf"
    install -m 0644 "${REPO_ROOT}/deploy/fail2ban/action.d/banhub.conf" "${ACTION_DST}"
    if [[ "${PREFIX}" != "/opt/fleet2ban" ]]; then
      sed -i "s|/opt/fleet2ban|${PREFIX}|g" "${ACTION_DST}"
    fi
    if [[ "${CONFIG_DIR}" != "/etc/fleet2ban" ]]; then
      sed -i "s|/etc/fleet2ban|${CONFIG_DIR}|g" "${ACTION_DST}"
    fi
    echo "    attach: action = %(action_)s"
    echo "            banhub[name=%(__name__)s]"
    echo "    do NOT attach banhub to the fleet2ban jail"
  else
    echo "==> poll mode: skipping banhub.conf action install"
  fi
  if command -v fail2ban-client >/dev/null 2>&1; then
    echo "==> validating fail2ban configuration before reload"
    if ! fail2ban-client -t; then
      echo "fail2ban configuration test failed; refusing to reload so running jails stay up" >&2
      exit 1
    fi
    fail2ban-client reload
  elif command -v systemctl >/dev/null 2>&1; then
    echo "fail2ban-client not found; cannot validate configuration before reload" >&2
    exit 1
  fi
else
  echo "    /etc/fail2ban not found; install fail2ban and copy deploy/fail2ban files later"
fi

echo "==> installing systemd unit"
install -m 0644 "${REPO_ROOT}/deploy/systemd/banprop.service" /etc/systemd/system/banprop.service
if [[ "${PREFIX}" != "/opt/fleet2ban" ]]; then
  sed -i "s|/opt/fleet2ban|${PREFIX}|g" /etc/systemd/system/banprop.service
fi
if [[ "${CONFIG_DIR}" != "/etc/fleet2ban" ]]; then
  sed -i "s|/etc/fleet2ban|${CONFIG_DIR}|g" /etc/systemd/system/banprop.service
fi
if [[ "${DATA_DIR}" != "/var/lib/fleet2ban" || "${LOG_DIR}" != "/var/log/fleet2ban" ]]; then
  sed -i "s|ReadWritePaths=/var/lib/fleet2ban /var/log/fleet2ban /run/fail2ban|ReadWritePaths=${DATA_DIR} ${LOG_DIR} /run/fail2ban|" /etc/systemd/system/banprop.service
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  if [[ "${START_SERVICE}" -eq 1 ]]; then
    systemctl enable banprop.service
    systemctl restart banprop.service
    echo "==> banprop.service enabled and restarted"
  else
    echo "==> skipped service start (--no-start)"
  fi
else
  echo "==> systemctl not available; start banprop manually"
fi

echo
echo "Agent installation complete."
echo "  config: ${CONFIG_FILE}"
echo "  host_id: ${HOST_ID}"
echo "  mode: ${MODE}"
echo "Register with: ${PREFIX}/venv/bin/banprop --config ${CONFIG_FILE} register"
