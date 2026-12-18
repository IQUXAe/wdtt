package proto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
)

const (
	// X25519KeyLen is the fixed 32-byte Curve25519 key size.
	X25519KeyLen = 32
	// ObfsKeyLen is the fixed 32-byte PSK/obfuscation key size.
	ObfsKeyLen = 32
	// AEADNonceLen is the 12-byte ChaCha20-Poly1305 / AES-GCM nonce size.
	AEADNonceLen = 12
)

// GenerateX25519KeyPair generates a random clamped Curve25519 key pair encoded in base64.
func GenerateX25519KeyPair() (privB64, pubB64 string, err error) {
	var priv [X25519KeyLen]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub), nil
}

// PublicKeyFromPrivate derives the base64-encoded public key from a private X25519 key.
func PublicKeyFromPrivate(privB64 string) (string, error) {
	raw, err := ValidateX25519Key(privB64)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// ValidateX25519Key decodes a 32-byte Curve25519 key encoded in base64.
func ValidateX25519Key(encoded string) ([]byte, error) {
	clean := strings.TrimSpace(encoded)
	if clean == "" {
		return nil, errors.New("empty X25519 key")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(clean)
		if err == nil && len(raw) == X25519KeyLen {
			return raw, nil
		}
	}
	return nil, errors.New("invalid X25519 key: expected 32-byte base64")
}

// ParseObfsKey parses a 32-byte PSK key from base64, raw-url base64, or hex.
func ParseObfsKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty obfs key")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ObfsKeyLen {
			return b, nil
		}
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ObfsKeyLen {
		return b, nil
	}
	return nil, fmt.Errorf("invalid obfs key: expected %d bytes (base64/hex)", ObfsKeyLen)
}

// GenerateObfsKey returns a cryptographically random 32-byte PSK encoded in RawURLEncoding.
func GenerateObfsKey() (string, error) {
	var b [ObfsKeyLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate obfs key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ZeroBytes overwrites a byte slice with zeros.
func ZeroBytes(b []byte) {
	clear(b)
}
