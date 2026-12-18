package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	cakeProtoVersion = 1
	helloFixedLen    = 1 + 1 + 2 + 8 + 1 + X25519KeyLen + X25519KeyLen + 32
	helloOKLen       = 1 + 1 + X25519KeyLen
	ControlPadding   = 24
)

// ControlConfig carries per-connection RTP M=1 control obfuscation parameters.
type ControlConfig struct {
	SSRC  uint32
	Seq   uint16
	TS    uint32
	Count atomic.Uint64
}

// NewControlConfig initializes randomized RTP state for handshake control messages.
func NewControlConfig() *ControlConfig {
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], mathrand.Uint64())
		copy(b[:8], tmp[:])
	}
	return &ControlConfig{
		SSRC: binary.BigEndian.Uint32(b[0:4]),
		Seq:  binary.BigEndian.Uint16(b[4:6]),
		TS:   binary.BigEndian.Uint32(b[6:10]),
	}
}

// SealControl wraps a handshake payload in RTP M=1 ChaCha20-Poly1305 using obfsKey.
func SealControl(dst, obfsKey, payload []byte, cfg *ControlConfig) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("cake: empty control payload")
	}
	aead, err := getControlAEAD(obfsKey)
	if err != nil {
		return nil, err
	}
	c := cfg.Count.Add(1) - 1
	seq, ts := cfg.Seq+uint16(c), cfg.TS+uint32(c)*960
	var nonce [AEADNonceLen]byte
	binary.BigEndian.PutUint32(nonce[0:4], cfg.SSRC)
	binary.BigEndian.PutUint16(nonce[4:6], seq)
	nonce[6] = 0x01
	binary.BigEndian.PutUint32(nonce[8:12], ts)

	padRand := randomPadLen(ControlPadding)
	padTotal := padRand + 1
	outLen := RTPHeaderLen + len(payload) + chacha20poly1305.Overhead + padTotal
	out := allocWireBuf(dst, outLen)
	writeRTPHeader(out, true, RTPPayloadType, seq, ts, cfg.SSRC)
	sealed := aead.Seal(out[RTPHeaderLen:RTPHeaderLen], nonce[:], payload, out[:RTPHeaderLen])
	if padRand > 0 {
		fillRandomPad(out[RTPHeaderLen+len(sealed) : RTPHeaderLen+len(sealed)+padRand])
	}
	out[outLen-1] = byte(padTotal)
	return out, nil
}

// OpenControl verifies and decrypts an RTP M=1 handshake control packet.
func OpenControl(obfsKey, wire, dst []byte) ([]byte, error) {
	if !IsControlPacket(wire) {
		return nil, errors.New("cake: not a control packet")
	}
	ssrc, seq, ts, body, err := stripRTPHeaderAndPadding(wire)
	if err != nil {
		return nil, err
	}
	if len(body) <= chacha20poly1305.Overhead {
		return nil, errors.New("cake: empty control body")
	}
	aead, err := getControlAEAD(obfsKey)
	if err != nil {
		return nil, err
	}
	var nonce [AEADNonceLen]byte
	binary.BigEndian.PutUint32(nonce[0:4], ssrc)
	binary.BigEndian.PutUint16(nonce[4:6], seq)
	nonce[6] = 0x01
	binary.BigEndian.PutUint32(nonce[8:12], ts)
	return aead.Open(dst[:0], nonce[:], body, wire[:RTPHeaderLen])
}

// ValidSessionID reports whether id is a valid transport session identifier (16..64 chars).
func ValidSessionID(id string) bool {
	if len(id) < 16 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// NormalizeSessionID trims whitespace and validates id.
func NormalizeSessionID(id string) string {
	trimmed := strings.TrimSpace(id)
	if !ValidSessionID(trimmed) {
		return ""
	}
	return trimmed
}

// ClientHello is the 1-RTT worker attach + authenticated key exchange payload.
type ClientHello struct {
	CipherCaps    uint8
	WorkerSlot    uint16
	WorkerAttempt uint64
	SessionID     string
	ClientPub     [X25519KeyLen]byte
	ClientEphPub  [X25519KeyLen]byte
	AuthProof     [32]byte
}

func computeHelloProof(staticDH []byte, sessionID string, clientEphPub []byte) [32]byte {
	mac := hmac.New(sha256.New, staticDH)
	mac.Write([]byte(sessionID))
	mac.Write(clientEphPub)
	var sum [32]byte
	copy(sum[:], mac.Sum(nil))
	return sum
}

// FormatClientHello creates an authenticated 1-RTT hello payload.
func FormatClientHello(
	sessionID string,
	slot uint16,
	attempt uint64,
	clientPriv, serverPub, clientEphPub []byte,
	cipherCaps uint8,
) ([]byte, error) {
	if !ValidSessionID(sessionID) {
		return nil, errors.New("cake: invalid session id")
	}
	if len(clientPriv) != X25519KeyLen || len(serverPub) != X25519KeyLen || len(clientEphPub) != X25519KeyLen {
		return nil, errors.New("cake: invalid X25519 key length")
	}
	clientPub, err := curve25519.X25519(clientPriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	staticDH, err := curve25519.X25519(clientPriv, serverPub)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(staticDH)
	proof := computeHelloProof(staticDH, sessionID, clientEphPub)

	buf := make([]byte, helloFixedLen+len(sessionID))
	buf[0] = cakeProtoVersion
	buf[1] = cipherCaps
	binary.BigEndian.PutUint16(buf[2:4], slot)
	binary.BigEndian.PutUint64(buf[4:12], attempt)
	buf[12] = byte(len(sessionID))
	pos := 13
	pos += copy(buf[pos:], sessionID)
	pos += copy(buf[pos:], clientPub)
	pos += copy(buf[pos:], clientEphPub)
	copy(buf[pos:], proof[:])
	return buf, nil
}

// ParseClientHello decodes a Cake ClientHello payload.
func ParseClientHello(raw []byte) (ClientHello, bool) {
	if len(raw) < helloFixedLen || raw[0] != cakeProtoVersion {
		return ClientHello{}, false
	}
	sidLen := int(raw[12])
	if sidLen < 16 || sidLen > 64 || len(raw) != helloFixedLen+sidLen {
		return ClientHello{}, false
	}
	pos := 13
	sid := string(raw[pos : pos+sidLen])
	if !ValidSessionID(sid) {
		return ClientHello{}, false
	}
	pos += sidLen
	var h ClientHello
	h.CipherCaps = raw[1]
	h.WorkerSlot = binary.BigEndian.Uint16(raw[2:4])
	h.WorkerAttempt = binary.BigEndian.Uint64(raw[4:12])
	h.SessionID = sid
	copy(h.ClientPub[:], raw[pos:pos+X25519KeyLen])
	pos += X25519KeyLen
	copy(h.ClientEphPub[:], raw[pos:pos+X25519KeyLen])
	pos += X25519KeyLen
	copy(h.AuthProof[:], raw[pos:pos+32])
	return h, true
}

// FormatServerHelloOK encodes the server's ephemeral reply and negotiated cipher.
func FormatServerHelloOK(cipherSuite uint8, serverEphPub []byte) ([]byte, error) {
	if len(serverEphPub) != X25519KeyLen {
		return nil, errors.New("cake: invalid server ephemeral key")
	}
	buf := make([]byte, helloOKLen)
	buf[0] = cakeProtoVersion
	buf[1] = cipherSuite
	copy(buf[2:], serverEphPub)
	return buf, nil
}

// ParseServerHelloOK decodes the server's 1-RTT hello response.
func ParseServerHelloOK(raw []byte) (cipherSuite uint8, serverEphPub []byte, ok bool) {
	if len(raw) != helloOKLen || raw[0] != cakeProtoVersion {
		return 0, nil, false
	}
	return raw[1], raw[2:], true
}

// VerifyAndDeriveServerSession validates ClientHello against static peer credentials
// and derives shared session keys using the relay's ephemeral keypair.
func VerifyAndDeriveServerSession(
	hello ClientHello,
	serverPriv, serverEphPriv, obfsKey []byte,
	allowedClientPub []byte,
) (SessionKeys, error) {
	if subtle.ConstantTimeCompare(hello.ClientPub[:], allowedClientPub) != 1 {
		return SessionKeys{}, errors.New("cake: unknown peer public key")
	}
	staticDH, err := curve25519.X25519(serverPriv, hello.ClientPub[:])
	if err != nil {
		return SessionKeys{}, err
	}
	defer ZeroBytes(staticDH)
	expectedProof := computeHelloProof(staticDH, hello.SessionID, hello.ClientEphPub[:])
	if subtle.ConstantTimeCompare(hello.AuthProof[:], expectedProof[:]) != 1 {
		return SessionKeys{}, errors.New("cake: peer proof mismatch")
	}
	esDH, err := curve25519.X25519(serverPriv, hello.ClientEphPub[:])
	if err != nil {
		return SessionKeys{}, err
	}
	defer ZeroBytes(esDH)
	eeDH, err := curve25519.X25519(serverEphPriv, hello.ClientEphPub[:])
	if err != nil {
		return SessionKeys{}, err
	}
	defer ZeroBytes(eeDH)
	suite := NegotiateCipher(hello.CipherCaps, PreferredCipherCaps())
	return deriveSessionKeys(suite, obfsKey, staticDH, esDH, eeDH, hello.SessionID)
}

// DeriveClientSession derives matching session keys from ServerHelloOK.
func DeriveClientSession(
	cipherSuite uint8,
	clientPriv, clientEphPriv, serverPub, serverEphPub, obfsKey []byte,
	sessionID string,
) (SessionKeys, error) {
	staticDH, err := curve25519.X25519(clientPriv, serverPub)
	if err != nil {
		return SessionKeys{}, err
	}
	defer ZeroBytes(staticDH)
	esDH, err := curve25519.X25519(clientEphPriv, serverPub)
	if err != nil {
		return SessionKeys{}, err
	}
	defer ZeroBytes(esDH)
	eeDH, err := curve25519.X25519(clientEphPriv, serverEphPub)
	if err != nil {
		return SessionKeys{}, err
	}
	defer ZeroBytes(eeDH)
	return deriveSessionKeys(cipherSuite, obfsKey, staticDH, esDH, eeDH, sessionID)
}

func deriveSessionKeys(suite uint8, obfsKey, staticDH, esDH, eeDH []byte, sessionID string) (SessionKeys, error) {
	var ikm [96]byte
	copy(ikm[0:32], staticDH)
	copy(ikm[32:64], esDH)
	copy(ikm[64:96], eeDH)
	defer ZeroBytes(ikm[:])

	kdf := hkdf.New(sha256.New, ikm[:], obfsKey, []byte("cake-session:"+sessionID))
	var material [32 + 32 + 16]byte
	if _, err := io.ReadFull(kdf, material[:]); err != nil {
		return SessionKeys{}, err
	}
	defer ZeroBytes(material[:])
	keys := SessionKeys{Cipher: suite}
	copy(keys.KeyC2S[:], material[0:32])
	copy(keys.KeyS2C[:], material[32:64])
	copy(keys.KeyHdr[:], material[64:80])
	return keys, nil
}

// GenerateRawX25519KeyPair returns clamped 32-byte private and public Curve25519 keys.
func GenerateRawX25519KeyPair() (priv, pub [X25519KeyLen]byte, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return priv, pub, err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	out, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return priv, pub, err
	}
	copy(pub[:], out)
	return priv, pub, nil
}
