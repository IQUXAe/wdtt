package main

import "testing"

func TestWindowsServerRejectionEventsAreBounded(t *testing.T) {
	for _, code := range []string{"wrong_password", "expired", "device_mismatch", "deactivated", "server_storage", "denied"} {
		frame := "SERVER_REJECTED_V1|" + code
		if got := safeRuntimeEvent("2026/12/05 18:54:30.123456 " + frame + "\n"); got != frame {
			t.Errorf("server rejection lost: got %q, want %q", got, frame)
		}
	}
	for _, raw := range []string{
		"SERVER_REJECTED_V1|unknown-private-reason",
		"SERVER_REJECTED_V1|device_mismatch|private-device-id",
		"SERVER_REJECTED_V1|device_mismatch\nsecret",
		"provider response: SERVER_REJECTED_V1|device_mismatch",
	} {
		if got := safeRuntimeEvent(raw); got != "" {
			t.Errorf("unbounded server rejection escaped: %q", got)
		}
	}
}

func TestRuntimeEventBoundary(t *testing.T) {
	for _, tt := range []struct{ raw, want string }{
		{"2026/10/05 12:34:56.123456 [CONNECTION] READY 2 udp\n", "[CONNECTION] READY 2 udp"},
		{"[CONNECTION] RETRYING 3", "[CONNECTION] RETRYING 3"},
		{"PROXY_READY|auto|127.0.0.1:1080|udp=true|auth=false", "PROXY_READY|auto|127.0.0.1:1080|udp=true|auth=false"},
		{"PROXY_READY|auto|0.0.0.0:1080|udp=true|auth=false", ""},
		{"PROXY_READY|auto|127.0.0.1:1080,192.168.42.10:1080|udp=true|auth=true", "PROXY_READY|auto|127.0.0.1:1080,192.168.42.10:1080|udp=true|auth=true"},
		{"PROXY_READY|http|192.168.42.10:1080|udp=false|auth=true", "PROXY_READY|http|192.168.42.10:1080|udp=false|auth=true"},
		{"PROXY_READY|auto|127.0.0.1:1080,192.168.42.10:1080|udp=true|auth=false", ""},
		{"PROXY_READY|auto|203.0.113.1:1080|udp=true|auth=true", ""},
		{"PROXY_READY|auto|192.168.42.10:70000|udp=true|auth=true", ""},
		{"PROXY_READY|auto|192.168.42.10:1080,192.168.42.11:1081|udp=true|auth=true", ""},
		{"PROXY_READY|auto|192.168.42.10:1080|udp=true|auth=true|secret", ""},
		{"provider response: PROXY_READY|auto|127.0.0.1:1080|udp=true|auth=false", ""},
		{"PROXY_READY|auto|127.0.0.1:1080|udp=true|auth=false\nsecret=new-token", ""},
		{"[CONNECTION] READY 2 udp secret=new-token", ""},
		{"PrivateKey = new-wireguard-key", ""},
		{"[UNDERLAY] error with sensitive-detail", "RUNTIME_ERROR_V1|underlay"},
		{"PROXY_ERROR|secret-detail", "PROXY_ERROR|runtime"},
		{"PROXY_ERROR|port_in_use|127.0.0.1:1080", "RUNTIME_ERROR_V1|proxy_port"},
		{"[КЛИЕНТ] Не удалось определить адрес сервера: sensitive-server.invalid secret", "RUNTIME_ERROR_V1|server_dns"},
		{"[КЛИЕНТ] Ошибка адреса сервера: sensitive-server.invalid secret", "RUNTIME_ERROR_V1|server_address"},
		{"[ФАТАЛ] Ошибка бинда динамического порта: sensitive error", "RUNTIME_ERROR_V1|transport_socket"},
		{"provider response: [КЛИЕНТ] Не удалось определить адрес сервера: secret", ""},
		{"[КЛИЕНТ] Не удалось определить адрес сервера: secret\nPROXY_READY|auto|127.0.0.1:1080|udp=true|auth=false", ""},
	} {
		if got := safeRuntimeEvent(tt.raw); got != tt.want {
			t.Errorf("event boundary: got %q, want %q", got, tt.want)
		}
	}
}
