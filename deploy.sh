#!/usr/bin/env bash
set -euo pipefail

BIN_PATH="/usr/local/bin/wdtt-server"
CONFIG_PATH="/etc/wdtt/config.json"
SERVICE_PATH="/etc/systemd/system/wdtt.service"
SYSCTL_PATH="/etc/sysctl.d/99-wdtt.conf"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage:
  sudo ./deploy.sh install [options]
      --host <domain-or-ip>   Public domain or IPv4 for client links (auto-detected if omitted)
      --port <port>           Server UDP listen port (default: 56000)
      --wg-port <port>        Internal WireGuard UDP port (default: 56001)
      --wg-mtu <num>          Server WireGuard interface MTU (default: 1360)
      --wg-backend <mode>     auto | kernel | userspace (default: auto)
      --manage-input          Restrict firewall UDP input rules to WDTT ports
      --peer <name>           Initial peer name (default: default)
      --dns <ip>              Default DNS in initial client link (default: 1.1.1.1)
      --mtu <num>             Default MTU in initial client link (default: 1360)
      --bin <path>            Use prebuilt wdtt-server binary instead of building with Go

  sudo ./deploy.sh add-peer <name> [--host <domain-or-ip>] [--port <port>] [--dns 1.1.1.1] [--mtu 1360]
  sudo ./deploy.sh del-peer <name>
  sudo ./deploy.sh list-peers
  sudo ./deploy.sh update [--bin /path/to/wdtt-server]
  sudo ./deploy.sh uninstall [--purge]
EOF
}

require_root() {
  if [[ ${EUID} -ne 0 ]]; then
    echo "Error: run this script as root (sudo)" >&2
    exit 1
  fi
}

require_systemd() {
  if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    echo "Error: systemd is required on this host" >&2
    exit 1
  fi
}

detect_public_host() {
  local ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -4fsSL --max-time 4 https://api.ipify.org 2>/dev/null || true)"
  elif command -v wget >/dev/null 2>&1; then
    ip="$(wget -qO- -T 4 https://api.ipify.org 2>/dev/null || true)"
  fi
  if [[ -z "${ip}" ]] && command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}' || true)"
  fi
  echo "${ip}"
}

install_binary() {
  local src_bin="$1"
  local tmp_bin
  tmp_bin="$(mktemp /tmp/wdtt-server.XXXXXX)"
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
  link="$(printf '%s\n' "${text}" | grep -m1 '^wdtt://' || true)"
  if [[ -n "${link}" ]] && command -v qrencode >/dev/null 2>&1; then
    echo
    qrencode -t ANSIUTF8 "${link}"
  fi
}

write_service() {
  cat >"${SERVICE_PATH}" <<EOF
[Unit]
Description=WDTT Static-Key WireGuard over TURN Tunnel Server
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
  local host="" port="56000" wg_port="56001" wg_mtu="1360" wg_backend="auto"
  local manage_input="false" peer="default" dns="1.1.1.1" mtu="1360" src_bin=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --host) host="${2:?missing --host}"; shift 2 ;;
      --port) port="${2:?missing --port}"; shift 2 ;;
      --wg-port) wg_port="${2:?missing --wg-port}"; shift 2 ;;
      --wg-mtu) wg_mtu="${2:?missing --wg-mtu}"; shift 2 ;;
      --wg-backend) wg_backend="${2:?missing --wg-backend}"; shift 2 ;;
      --manage-input) manage_input="true"; shift ;;
      --peer) peer="${2:?missing --peer}"; shift 2 ;;
      --dns) dns="${2:?missing --dns}"; shift 2 ;;
      --mtu) mtu="${2:?missing --mtu}"; shift 2 ;;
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
      -wg-port "${wg_port}" \
      -wg-mtu "${wg_mtu}" \
      -wg-backend "${wg_backend}" \
      -manage-input="${manage_input}" \
      -host "${host}" \
      -peer "${peer}" \
      -dns "${dns}" \
      -mtu "${mtu}")"
    printf '%s\n' "${init_out}"
  else
    echo "Existing config kept at ${CONFIG_PATH}"
  fi

  tune_udp_buffers
  write_service
  systemctl daemon-reload
  systemctl enable --now wdtt
  if ! systemctl is-active --quiet wdtt; then
    echo "Error: wdtt.service failed to start" >&2
    systemctl status wdtt --no-pager || true
    exit 1
  fi

  echo "Service started: wdtt.service"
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
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet wdtt 2>/dev/null; then
    systemctl reload wdtt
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
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet wdtt 2>/dev/null; then
    systemctl reload wdtt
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
      *) echo "Unknown option for update: $1" >&2; exit 1 ;;
    esac
  done
  require_root
  require_systemd
  install_binary "${src_bin}"
  tune_udp_buffers
  systemctl restart wdtt
  systemctl is-active wdtt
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
    systemctl disable --now wdtt 2>/dev/null || true
    rm -f "${SERVICE_PATH}"
    systemctl daemon-reload 2>/dev/null || true
  fi
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" -config "${CONFIG_PATH}" -network-cleanup || true
    rm -f "${BIN_PATH}"
  fi
  if [[ "${purge}" == "true" ]]; then
    rm -rf /etc/wdtt
    rm -f "${SYSCTL_PATH}"
    if command -v sysctl >/dev/null 2>&1; then
      sysctl --system >/dev/null 2>&1 || true
    fi
    echo "Removed wdtt-server, service unit, sysctl tuning, and /etc/wdtt"
  else
    echo "Removed wdtt-server and service unit (kept /etc/wdtt)"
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
