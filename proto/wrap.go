package proto

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	// WrapKeyLen is the derived ChaCha20 key size in bytes.
	WrapKeyLen = 32
	// WrapNonceLen is the 96-bit ChaCha20 / ChaCha20-Poly1305 nonce size.
	WrapNonceLen = 12
)

// DeriveWrapKey derives a 32-byte session wrap key from the connection password.
func DeriveWrapKey(password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("empty password")
	}
	key := make([]byte, WrapKeyLen)
	reader := hkdf.New(
		sha256.New,
		[]byte(password),
		[]byte("WDTT-WRAP-v1"),
		[]byte("rtp-obfs/chacha20poly1305"),
	)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive wrap key: %w", err)
	}
	return key, nil
}

// WrapKeyID returns a short collision-resistant identifier for a password.
func WrapKeyID(password string) string {
	sum := sha256.Sum256([]byte("WDTT-WRAP-ID-v1\x00" + password))
	return hex.EncodeToString(sum[:8])
}

// ZeroBytes clears sensitive key material in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
