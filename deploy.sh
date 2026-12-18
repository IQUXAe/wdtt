#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_PATH="/usr/local/bin/cake-server"
CONFIG_PATH="/etc/cake/config.json"
SERVICE_PATH="/etc/systemd/system/cake.service"
SYSCTL_PATH="/etc/sysctl.d/99-cake.conf"

usage() {
  cat <<'EOF'
Usage:
  sudo ./deploy.sh install [options]
  sudo ./deploy.sh add-peer <name> [--host <domain-or-ip>] [--port <port>] [--dns 1.1.1.1] [--mtu 1360]
  sudo ./deploy.sh del-peer <name>
  sudo ./deploy.sh list-peers
  sudo ./deploy.sh update [--bin <path-to-cake-server>]
  sudo ./deploy.sh uninstall [--purge]

Install options:
  --host <domain-or-ip>   Public IP or domain written into cake:// links (auto-detected if omitted)
  --port <port>           Public UDP listen port (default: 56000)
  --mtu <mtu>             Server TUN and client link MTU (default: 1360)
  --manage-input          Let cake-server manage INPUT firewall rules for its UDP port
  --peer <name>           Initial peer name (default: default)
  --dns <ip>              Client DNS written into initial cake:// link (default: 1.1.1.1)
  --bin <path>            Prebuilt cake-server binary (skips Go compilation if Go is not installed)
EOF
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: run with sudo or as root" >&2
    exit 1
  fi
}

require_systemd() {
  if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    echo "Error: systemd is required for install/update" >&2
    exit 1
  fi
}

detect_public_host() {
  local ip=""
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ipv4.icanhazip.com"; do
    ip="$(curl -4fsS --max-time 4 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      printf '%s\n' "${ip}"
      return 0
    fi
  done
  return 1
}

install_binary() {
  local src_bin="$1"
  local tmp_bin
  tmp_bin="$(mktemp /tmp/cake-server.XXXXXX)"
  trap 'rm -f "${tmp_bin:-}"' RETURN

  if [[ -n "${src_bin}" ]]; then
    if [[ ! -f "${src_bin}" ]]; then
      echo "Error: binary not found: ${src_bin}" >&2
      exit 1
    fi
    cp -- "${src_bin}" "${tmp_bin}"
  else
    if ! command -v go >/dev/null 2>&1; then
      echo "Error: Go is not installed and --bin was not provided" >&2
      exit 1
    fi
    if [[ ! -f "${SCRIPT_DIR}/go.mod" ]]; then
      echo "Error: go.mod not found in ${SCRIPT_DIR}; pass --bin <path>" >&2
      exit 1
    fi
    (cd "${SCRIPT_DIR}" && go build -trimpath -ldflags="-s -w" -o "${tmp_bin}" .)
  fi

  install -m 0755 "${tmp_bin}" "${BIN_PATH}"
}

print_qr_from_output() {
  local text="$1"
  local link
  link="$(printf '%s\n' "${text}" | grep -m1 '^cake://' || true)"
  if [[ -n "${link}" ]] && command -v qrencode >/dev/null 2>&1; then
    echo
    qrencode -t ANSIUTF8 "${link}"
  fi
}

write_service() {
  cat >"${SERVICE_PATH}" <<EOF
[Unit]
Description=Cake Single-Pass Multipath Tunnel Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} -config ${CONFIG_PATH}
ExecReload=/bin/kill -HUP \$MAINPID
ExecStopPost=-${BIN_PATH} -config ${CONFIG_PATH} -network-cleanup
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
}

tune_udp_buffers() {
  if [[ -d /etc/sysctl.d ]]; then
    if command -v modprobe >/dev/null 2>&1; then
      modprobe tcp_bbr 2>/dev/null || true
    fi
    cat >"${SYSCTL_PATH}" <<'EOF'
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.core.rmem_default=1048576
net.core.wmem_default=1048576
net.core.netdev_max_backlog=16384
net.ipv4.tcp_mtu_probing=1
EOF
    if [[ -r /proc/sys/net/ipv4/tcp_available_congestion_control ]] && grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
      cat >>"${SYSCTL_PATH}" <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    fi
    if command -v sysctl >/dev/null 2>&1; then
      sysctl -p "${SYSCTL_PATH}" >/dev/null 2>&1 || true
    fi
  fi
}

cmd_install() {
  local host="" port="56000" mtu="1360"
  local manage_input="false" peer="default" dns="1.1.1.1" src_bin=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --host) host="${2:?missing --host}"; shift 2 ;;
      --port) port="${2:?missing --port}"; shift 2 ;;
      --mtu) mtu="${2:?missing --mtu}"; shift 2 ;;
      --manage-input) manage_input="true"; shift ;;
      --peer) peer="${2:?missing --peer}"; shift 2 ;;
      --dns) dns="${2:?missing --dns}"; shift 2 ;;
      --bin) src_bin="${2:?missing --bin}"; shift 2 ;;
      *) echo "Unknown option for install: $1" >&2; usage; exit 1 ;;
    esac
  done

  require_root
  require_systemd
  install_binary "${src_bin}"

  if [[ -z "${host}" ]]; then
    host="$(detect_public_host)"
  fi
  if [[ -z "${host}" ]]; then
    echo "Error: could not detect public IPv4; pass --host <domain-or-ip>" >&2
    exit 1
  fi

  local init_out=""
  if [[ ! -f "${CONFIG_PATH}" ]]; then
    init_out="$("${BIN_PATH}" init \
      -config "${CONFIG_PATH}" \
      -listen "0.0.0.0:${port}" \
      -mtu "${mtu}" \
      -manage-input="${manage_input}" \
      -host "${host}" \
      -peer "${peer}" \
      -dns "${dns}")"
    printf '%s\n' "${init_out}"
  else
    echo "Existing config kept at ${CONFIG_PATH}"
  fi

  tune_udp_buffers
  write_service
  systemctl daemon-reload
  systemctl enable --now cake
  if ! systemctl is-active --quiet cake; then
    echo "Error: cake.service failed to start" >&2
    systemctl status cake --no-pager || true
    exit 1
  fi

  echo "Service started: cake.service"
  print_qr_from_output "${init_out}"
}

cmd_add_peer() {
  local name="${1:-}"
  if [[ -z "${name}" || "${name}" == --* ]]; then
    echo "Usage: sudo ./deploy.sh add-peer <name> [--host <domain-or-ip>] [--port <port>] [--dns 1.1.1.1] [--mtu 1360]" >&2
    exit 1
  fi
  shift

  local host="" port="0" dns="1.1.1.1" mtu="1360"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --host) host="${2:?missing --host}"; shift 2 ;;
      --port) port="${2:?missing --port}"; shift 2 ;;
      --dns) dns="${2:?missing --dns}"; shift 2 ;;
      --mtu) mtu="${2:?missing --mtu}"; shift 2 ;;
      *) echo "Unknown option for add-peer: $1" >&2; exit 1 ;;
    esac
  done

  require_root
  if [[ -z "${host}" ]]; then
    host="$(detect_public_host)"
  fi
  if [[ -z "${host}" ]]; then
    echo "Error: could not detect public IPv4; pass --host <domain-or-ip>" >&2
    exit 1
  fi

  local out
  out="$("${BIN_PATH}" add-peer \
    -config "${CONFIG_PATH}" \
    -name "${name}" \
    -host "${host}" \
    -port "${port}" \
    -dns "${dns}" \
    -mtu "${mtu}")"
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet cake 2>/dev/null; then
    systemctl reload cake
  fi
  printf '%s\n' "${out}"
  print_qr_from_output "${out}"
}

cmd_del_peer() {
  local name="${1:-}"
  if [[ -z "${name}" ]]; then
    echo "Usage: sudo ./deploy.sh del-peer <name>" >&2
    exit 1
  fi
  require_root
  "${BIN_PATH}" del-peer -config "${CONFIG_PATH}" -name "${name}"
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet cake 2>/dev/null; then
    systemctl reload cake
  fi
}

cmd_list_peers() {
  require_root
  "${BIN_PATH}" list-peers -config "${CONFIG_PATH}"
}

cmd_update() {
  local src_bin=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --bin) src_bin="${2:?missing --bin}"; shift 2 ;;
      *) echo "Unknown option for update: $1" >&2; usage; exit 1 ;;
    esac
  done
  require_root
  require_systemd
  install_binary "${src_bin}"
  write_service
  systemctl daemon-reload
  tune_udp_buffers
  systemctl restart cake
  systemctl is-active cake
}

cmd_uninstall() {
  local purge="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --purge) purge="true"; shift ;;
      *) echo "Unknown option for uninstall: $1" >&2; exit 1 ;;
    esac
  done
  require_root
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now cake 2>/dev/null || true
    rm -f "${SERVICE_PATH}"
    systemctl daemon-reload 2>/dev/null || true
  fi
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" -config "${CONFIG_PATH}" -network-cleanup || true
    rm -f "${BIN_PATH}"
  fi
  if [[ "${purge}" == "true" ]]; then
    rm -rf /etc/cake
    rm -f "${SYSCTL_PATH}"
    if command -v sysctl >/dev/null 2>&1; then
      sysctl --system >/dev/null 2>&1 || true
    fi
    echo "Removed cake-server, service unit, sysctl tuning, and /etc/cake"
  else
    echo "Removed cake-server and service unit (kept /etc/cake)"
  fi
}

main() {
  local cmd="${1:-help}"
  shift || true
  case "${cmd}" in
    install) cmd_install "$@" ;;
    add-peer) cmd_add_peer "$@" ;;
    del-peer) cmd_del_peer "$@" ;;
    list-peers) cmd_list_peers ;;
    update) cmd_update "$@" ;;
    uninstall) cmd_uninstall "$@" ;;
    help|-h|--help) usage ;;
    *) echo "Unknown command: ${cmd}" >&2; usage; exit 1 ;;
  esac
}

main "$@"
