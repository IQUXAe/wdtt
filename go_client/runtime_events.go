package main

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var safeRuntimeLogLine = regexp.MustCompile(`^(\[CONNECTION\] (READY [0-9]+ (udp|tcp|tls|tls-front|h2|h3)|TRY (udp|tcp|tls|tls-front|h2|h3)|PAUSED [0-9]+ [0-9]+|RETRYING [0-9]+)|PROXY_READY\|(auto|socks5|http)\|127\.0\.0\.1:[0-9]+\|udp=(true|false)\|auth=(true|false))$`)
var runtimeLogTimestamp = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} `)

// Rejection details come from the server. Only these public reason codes may
// cross the Windows IPC/log boundary; an unknown reason has no raw text.
func serverRejectionCode(reason string) string {
	switch reason {
	case "wrong_password", "expired", "device_mismatch", "deactivated", "server_storage", "denied":
		return reason
	default:
		return "denied"
	}
}

// Only the Windows logger calls this filter. It is platform-independent so
// regression tests can exercise provider-secret rejection on every CI host.
func safeRuntimeEvent(raw string) string {
	line := strings.TrimSpace(raw)
	line = runtimeLogTimestamp.ReplaceAllString(line, "")
	if strings.ContainsAny(line, "\r\n") {
		return ""
	}
	switch {
	case strings.HasPrefix(line, "SERVER_REJECTED_V1|"):
		code := strings.TrimPrefix(line, "SERVER_REJECTED_V1|")
		if code == serverRejectionCode(code) {
			return line
		}
		return ""
	case line == "TRAFFIC_STATUS_V1|quota_both_exhausted" || line == "TRAFFIC_STATUS_V1|available" || line == "TRAFFIC_STATUS_V1|quota_exhausted" || line == "TRAFFIC_STATUS_V1|quota_download_exhausted" || line == "TRAFFIC_STATUS_V1|quota_upload_exhausted" || line == "TRAFFIC_STATUS_V1|paused":
		return line
	case validRuntimePaths(line):
		return line
	case validTrafficCounters(line):
		return line
	case validRuntimeTelemetry(line):
		return line
	case safeRuntimeLogLine.MatchString(line):
		return line
	case safeProxyReady(line):
		return line
	case strings.HasPrefix(line, "[КЛИЕНТ] Не удалось определить адрес сервера:"):
		return "RUNTIME_ERROR_V1|server_dns"
	case strings.HasPrefix(line, "[КЛИЕНТ] Ошибка адреса сервера:"):
		return "RUNTIME_ERROR_V1|server_address"
	case strings.HasPrefix(line, "[ФАТАЛ] Ошибка бинда динамического порта:"):
		return "RUNTIME_ERROR_V1|transport_socket"
	case strings.HasPrefix(line, "PROXY_ERROR|port_in_use|"):
		return "RUNTIME_ERROR_V1|proxy_port"
	case strings.HasPrefix(line, "PROXY_ERROR|"):
		return "PROXY_ERROR|runtime"
	case strings.HasPrefix(line, "VPN_ERROR|"):
		return "VPN_ERROR|runtime"
	case strings.HasPrefix(line, "[UNDERLAY]"):
		return "RUNTIME_ERROR_V1|underlay"
	}
	return ""
}

func safeProxyReady(line string) bool {
	parts := strings.Split(line, "|")
	if len(parts) != 5 || parts[0] != "PROXY_READY" || (parts[1] != "auto" && parts[1] != "socks5" && parts[1] != "http") ||
		(parts[3] != "udp=true" && parts[3] != "udp=false") || (parts[4] != "auth=true" && parts[4] != "auth=false") {
		return false
	}
	addresses := strings.Split(parts[2], ",")
	if len(addresses) < 1 || len(addresses) > 2 {
		return false
	}
	lastPort := ""
	seen := map[string]bool{}
	for _, address := range addresses {
		host, port, err := net.SplitHostPort(address)
		ip, parseErr := netip.ParseAddr(host)
		number, portErr := strconv.Atoi(port)
		if err != nil || parseErr != nil || portErr != nil || number < 1024 || number > 65535 || !ip.Is4() ||
			(host != "127.0.0.1" && (!ip.IsPrivate() || parts[4] != "auth=true")) || seen[address] || (lastPort != "" && port != lastPort) {
			return false
		}
		seen[address] = true
		lastPort = port
	}
	return true
}
