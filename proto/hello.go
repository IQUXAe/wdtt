package proto

import (
	"fmt"
	"strings"
)

// HelloReplyOK is returned in an AEAD-authenticated control packet once the
// server attaches a client worker to its multipath WireGuard relay.
var HelloReplyOK = []byte("OK")

// ValidSessionID reports whether id is a valid transport session identifier
// (16..64 ASCII characters from [a-zA-Z0-9_-]).
func ValidSessionID(id string) bool {
	if len(id) < 16 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// NormalizeSessionID trims whitespace and returns id if ValidSessionID(id) is true.
func NormalizeSessionID(id string) string {
	trimmed := strings.TrimSpace(id)
	if !ValidSessionID(trimmed) {
		return ""
	}
	return trimmed
}

// FormatHello encodes the multipath worker attachment request.
func FormatHello(sessionID string, worker Worker) ([]byte, error) {
	if !ValidSessionID(sessionID) {
		return nil, fmt.Errorf("invalid session id")
	}
	if !worker.Valid() {
		return nil, fmt.Errorf("invalid worker reference")
	}
	return []byte(fmt.Sprintf("H1:%s:%s", sessionID, worker.String())), nil
}

// ParseHello decodes a worker attachment request produced by FormatHello.
func ParseHello(raw []byte) (string, Worker, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "H1:") {
		return "", Worker{}, false
	}
	rest := strings.TrimPrefix(trimmed, "H1:")
	sessionID, workerStr, ok := strings.Cut(rest, ":")
	if !ok || !ValidSessionID(sessionID) {
		return "", Worker{}, false
	}
	worker, valid := ParseWorker(workerStr)
	if !valid {
		return "", Worker{}, false
	}
	return sessionID, worker, true
}
