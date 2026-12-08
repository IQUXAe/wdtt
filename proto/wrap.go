package proto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// WrapKeyLen is the ChaCha20 / ChaCha20-Poly1305 obfuscation key size in bytes.
	WrapKeyLen = 32
	// WrapNonceLen is the 96-bit ChaCha20 / ChaCha20-Poly1305 nonce size.
	WrapNonceLen = 12
)

// GenerateObfsKey generates a random 32-byte key encoded as raw base64url.
func GenerateObfsKey() (string, error) {
	var raw [WrapKeyLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate obfs key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// ParseObfsKey decodes a 32-byte key from base64url/base64 (raw or padded) or hex.
func ParseObfsKey(encoded string) ([]byte, error) {
	clean := strings.TrimSpace(encoded)
	if clean == "" {
		return nil, errors.New("empty obfs key")
	}

	var (
		decoded []byte
		err     error
	)
	if len(clean) == hex.EncodedLen(WrapKeyLen) {
		if decoded, err = hex.DecodeString(clean); err == nil && len(decoded) == WrapKeyLen {
			return decoded, nil
		}
	}

	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if decoded, err = enc.DecodeString(clean); err == nil && len(decoded) == WrapKeyLen {
			return decoded, nil
		}
	}
	return nil, errors.New("invalid obfs key: expected 32-byte base64 or hex")
}

// ZeroBytes clears sensitive key material in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
