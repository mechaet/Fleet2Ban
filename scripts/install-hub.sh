#!/usr/bin/env bash
# Idempotent installer for the Fleet2Ban orchestrator (banhub).
# Creates a dedicated system user, a Python venv under /opt/fleet2ban,
# writes /etc/fleet2ban/banhub.yaml, generates an admin token, optionally
# issues a self-signed TLS certificate, and enables banhub.service.
set -euo pipefail

PREFIX="/opt/fleet2ban"
CONFIG_DIR="/etc/fleet2ban"
DATA_DIR="/var/lib/fleet2ban"
LOG_DIR="/var/log/fleet2ban"
LISTEN_HOST="0.0.0.0"
LISTEN_PORT="8443"
ENABLE_TLS=1
SELF_SIGNED=1
TLS_CERT=""
TLS_KEY=""
START_SERVICE=1
NEVER_BAN=()
SANS=()
REPO_ROOT=""

usage() {
  cat <<'EOF'
Usage: install-hub.sh [options]

  --prefix DIR           Install prefix (default: /opt/fleet2ban)
  --config-dir DIR       Config directory (default: /etc/fleet2ban)
  --data-dir DIR         Data directory (default: /var/lib/fleet2ban)
  --listen-host ADDR     Bind address (default: 0.0.0.0)
  --listen-port PORT     Bind port (default: 8443)
  --tls                  Enable TLS (default)
  --no-tls               Listen without TLS (lab only)
  --self-signed          Generate a self-signed cert if none is provided (default with --tls)
  --tls-cert PATH        Use an existing certificate (external cert manager)
  --tls-key PATH         Use an existing private key
  --never-ban CIDR       Extra never_ban entry (repeatable)
  --san NAME             Extra TLS SAN hostname or IP (repeatable)
  --no-start             Install files but do not enable/start the service
  --repo DIR             Source tree to install from (default: parent of this script)
  -h, --help             Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --config-dir) CONFIG_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --listen-host) LISTEN_HOST="$2"; shift 2 ;;
    --listen-port) LISTEN_PORT="$2"; shift 2 ;;
    --tls) ENABLE_TLS=1; shift ;;
    --no-tls) ENABLE_TLS=0; SELF_SIGNED=0; shift ;;
    --self-signed) SELF_SIGNED=1; ENABLE_TLS=1; shift ;;
    --tls-cert) TLS_CERT="$2"; ENABLE_TLS=1; SELF_SIGNED=0; shift 2 ;;
    --tls-key) TLS_KEY="$2"; ENABLE_TLS=1; SELF_SIGNED=0; shift 2 ;;
    --never-ban) NEVER_BAN+=("$2"); shift 2 ;;
    --san) SANS+=("$2"); shift 2 ;;
    --no-start) START_SERVICE=0; shift ;;
    --repo) REPO_ROOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "install-hub.sh must run as root" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${REPO_ROOT}" ]]; then
  REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

if [[ ! -f "${REPO_ROOT}/pyproject.toml" ]]; then
  echo "could not find Fleet2Ban sources at ${REPO_ROOT}" >&2
  exit 1
fi

echo "==> creating system user fleet2ban"
if ! id -u fleet2ban >/dev/null 2>&1; then
  useradd --system --home "${DATA_DIR}" --shell /usr/sbin/nologin --user-group fleet2ban
fi

echo "==> creating directories"
install -d -m 0755 "${PREFIX}"
install -d -m 0750 -o fleet2ban -g fleet2ban "${DATA_DIR}" "${LOG_DIR}"
install -d -m 0750 -o root -g fleet2ban "${CONFIG_DIR}"
install -d -m 0750 -o root -g fleet2ban "${CONFIG_DIR}/tls"

echo "==> installing Python venv at ${PREFIX}/venv"
if [[ ! -x "${PREFIX}/venv/bin/python" ]]; then
  python3 -m venv "${PREFIX}/venv"
fi
"${PREFIX}/venv/bin/pip" install --upgrade pip >/dev/null
"${PREFIX}/venv/bin/pip" install "${REPO_ROOT}"

echo "==> writing ${CONFIG_DIR}/banhub.yaml"
CONFIG_FILE="${CONFIG_DIR}/banhub.yaml"
if [[ ! -f "${CONFIG_FILE}" ]]; then
  {
    echo "listen_host: ${LISTEN_HOST}"
    echo "listen_port: ${LISTEN_PORT}"
    echo "database: ${DATA_DIR}/banhub.sqlite"
    if [[ "${ENABLE_TLS}" -eq 1 ]]; then
      echo "tls_cert: ${TLS_CERT:-${CONFIG_DIR}/tls/cert.pem}"
      echo "tls_key: ${TLS_KEY:-${CONFIG_DIR}/tls/key.pem}"
    else
      echo "tls_cert: null"
      echo "tls_key: null"
    fi
    echo "admin_token_file: ${CONFIG_DIR}/admin.token"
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
    echo "jail_regex: \"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$\""
    echo "jail_allowlist: []"
    echo "max_bans: 100000"
    echo "max_bans_per_peer: 10000"
    echo "max_ban_ttl: 604800"
    echo "rate_limit_posts: 60"
    echo "rate_limit_window_seconds: 60"
    echo "peer_online_seconds: 90"
    echo "enable_docs: false"
    echo "max_request_bytes: 16384"
    echo "max_reason_length: 256"
    echo "max_metadata_bytes: 2048"
    echo "log_level: INFO"
  } > "${CONFIG_FILE}"
  chown root:fleet2ban "${CONFIG_FILE}"
  chmod 0640 "${CONFIG_FILE}"
else
  echo "    keeping existing ${CONFIG_FILE}"
fi

if [[ "${ENABLE_TLS}" -eq 1 ]]; then
  CERT_PATH="${TLS_CERT:-${CONFIG_DIR}/tls/cert.pem}"
  KEY_PATH="${TLS_KEY:-${CONFIG_DIR}/tls/key.pem}"
  if [[ -n "${TLS_CERT}" && -n "${TLS_KEY}" ]]; then
    echo "==> using provided TLS certificate ${CERT_PATH}"
  elif [[ "${SELF_SIGNED}" -eq 1 ]]; then
    if [[ ! -f "${CERT_PATH}" || ! -f "${KEY_PATH}" ]]; then
      echo "==> generating self-signed TLS certificate"
      SAN_ARGS=()
      # Include the hub's real hostname(s) and IP(s) so peers can verify TLS.
      if command -v hostname >/dev/null 2>&1; then
        HOST_FQDN="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
        if [[ -n "${HOST_FQDN}" ]]; then
          SAN_ARGS+=(--san "${HOST_FQDN}")
        fi
        HOST_SHORT="$(hostname -s 2>/dev/null || true)"
        if [[ -n "${HOST_SHORT}" && "${HOST_SHORT}" != "${HOST_FQDN}" ]]; then
          SAN_ARGS+=(--san "${HOST_SHORT}")
        fi
        for addr in $(hostname -I 2>/dev/null || true); do
          SAN_ARGS+=(--san "${addr}")
        done
      fi
      for san in "${SANS[@]+"${SANS[@]}"}"; do
        SAN_ARGS+=(--san "${san}")
      done
      "${PREFIX}/venv/bin/banhub" gen-cert --cert "${CERT_PATH}" --key "${KEY_PATH}" --cn banhub "${SAN_ARGS[@]+"${SAN_ARGS[@]}"}"
    else
      echo "==> keeping existing TLS certificate"
    fi
    chown root:fleet2ban "${CERT_PATH}" "${KEY_PATH}"
    chmod 0640 "${CERT_PATH}"
    chmod 0640 "${KEY_PATH}"
  fi
fi

echo "==> initializing database and admin token"
if [[ ! -f "${CONFIG_DIR}/admin.token" ]]; then
  "${PREFIX}/venv/bin/banhub" --config "${CONFIG_FILE}" init --token-file "${CONFIG_DIR}/admin.token" --quiet
  chown root:fleet2ban "${CONFIG_DIR}/admin.token"
  chmod 0640 "${CONFIG_DIR}/admin.token"
  echo "    admin token written to ${CONFIG_DIR}/admin.token"
else
  "${PREFIX}/venv/bin/banhub" --config "${CONFIG_FILE}" init --quiet || true
  echo "    keeping existing admin token"
fi
if [[ -f "${DATA_DIR}/banhub.sqlite" ]]; then
  chown fleet2ban:fleet2ban "${DATA_DIR}/banhub.sqlite" || true
fi
chown -R fleet2ban:fleet2ban "${DATA_DIR}"

echo "==> installing systemd unit"
install -m 0644 "${REPO_ROOT}/deploy/systemd/banhub.service" /etc/systemd/system/banhub.service
# Rewrite ExecStart if a custom prefix was requested.
if [[ "${PREFIX}" != "/opt/fleet2ban" ]]; then
  sed -i "s|/opt/fleet2ban|${PREFIX}|g" /etc/systemd/system/banhub.service
fi
if [[ "${CONFIG_DIR}" != "/etc/fleet2ban" ]]; then
  sed -i "s|/etc/fleet2ban|${CONFIG_DIR}|g" /etc/systemd/system/banhub.service
fi
if [[ "${DATA_DIR}" != "/var/lib/fleet2ban" || "${LOG_DIR}" != "/var/log/fleet2ban" ]]; then
  sed -i "s|ReadWritePaths=/var/lib/fleet2ban /var/log/fleet2ban|ReadWritePaths=${DATA_DIR} ${LOG_DIR}|" /etc/systemd/system/banhub.service
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  if [[ "${START_SERVICE}" -eq 1 ]]; then
    systemctl enable banhub.service
    systemctl restart banhub.service
    echo "==> banhub.service enabled and restarted"
  else
    echo "==> skipped service start (--no-start)"
  fi
else
  echo "==> systemctl not available; start banhub manually"
fi

echo
echo "Hub installation complete."
echo "  config: ${CONFIG_FILE}"
echo "  admin token: ${CONFIG_DIR}/admin.token"
echo "Create a peer token with:"
echo "  ${PREFIX}/venv/bin/banhub --config ${CONFIG_FILE} token create --peer HOST_ID"
