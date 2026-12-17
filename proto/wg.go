package proto

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// WGKeyToHex decodes a base64 WireGuard key and encodes it as lowercase hex for UAPI/IPC.
func WGKeyToHex(encoded string) (string, error) {
	raw, err := ValidateWGKey(encoded)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// WGHexToBase64 converts a 64-char hex WireGuard key into canonical base64.
func WGHexToBase64(value string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return "", err
	}
	if len(raw) != wgKeyLen {
		return "", fmt.Errorf("key length %d != %d", len(raw), wgKeyLen)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
