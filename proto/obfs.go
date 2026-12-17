package proto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// RTPHeaderLen is the fixed RTP v2 header size on every wire datagram.
	RTPHeaderLen = 12
	// RTPPayloadType is dynamic PT=111 (OPUS) for DPI obfuscation.
	RTPPayloadType uint8 = 111
	// KeepaliveByte is the single-byte control keepalive payload.
	KeepaliveByte byte = 0xFF
	// DefaultPaddingMax caps random RTP padding on large data packets so bulk
	// throughput keeps maximum MTU headroom while retaining valid RTP padding.
	DefaultPaddingMax = 4
	// ControlPaddingMax randomizes control packet sizes (hello, keepalive).
	ControlPaddingMax = 24
	// SmallPacketPaddingMax hides fixed-size WireGuard handshake/keepalive lengths.
	SmallPacketPaddingMax = 48
	// SmallPacketThreshold is the WG payload size below which wider padding applies.
	SmallPacketThreshold = 180
	// HeaderMaskLen is the number of leading WireGuard bytes masked on large data packets.
	// It covers the 16-byte WG Type 4 unencrypted header plus 16 bytes of prefix;
	// the remaining bytes in large Type 4 packets are already ChaCha20-Poly1305 ciphertext.
	HeaderMaskLen = 32
	// MaxWireOverhead is the safe extra buffer headroom for RTP + tag + padding.
	MaxWireOverhead = RTPHeaderLen + chacha20poly1305.Overhead + SmallPacketPaddingMax + 1
)

var aeadCache sync.Map

func getAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != WrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes", WrapKeyLen)
	}
	keyStr := string(key)
	if val, ok := aeadCache.Load(keyStr); ok {
		return val.(cipher.AEAD), nil
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	aeadCache.Store(keyStr, aead)
	return aead, nil
}

// EvictAEADCache removes cached cipher state when a wrap key is rotated out.
func EvictAEADCache(key []byte) {
	if len(key) > 0 {
		aeadCache.Delete(string(key))
	}
}

// ObfsConfig holds per-session RTP obfuscation parameters.
type ObfsConfig struct {
	SSRC        uint32
	PayloadType uint8
	PaddingMax  int
}

// NewObfsConfig creates a config with a random SSRC and OPUS PT=111 defaults.
func NewObfsConfig() *ObfsConfig {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		binary.BigEndian.PutUint32(buf[:], mathrand.Uint32())
	}
	return &ObfsConfig{
		SSRC:        binary.BigEndian.Uint32(buf[:]),
		PayloadType: RTPPayloadType,
		PaddingMax:  DefaultPaddingMax,
	}
}

// ObfsState tracks per-direction monotonic RTP sequence numbers and timestamps.
type ObfsState struct {
	initSeq uint16
	initTs  uint32
	count   atomic.Uint64
}

// NewObfsState creates a send state with random initial sequence and timestamp.
func NewObfsState() *ObfsState {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		var fallback [8]byte
		binary.BigEndian.PutUint64(fallback[:], mathrand.Uint64()) // fallback entropy only if OS CSPRNG fails
		copy(buf[:], fallback[:])
	}
	return &ObfsState{
		initSeq: binary.BigEndian.Uint16(buf[0:2]),
		initTs:  binary.BigEndian.Uint32(buf[2:6]),
	}
}

func (s *ObfsState) nextSeqTs() (uint16, uint32) {
	c := s.count.Add(1) - 1
	seq := s.initSeq + uint16(c)
	ts := s.initTs + uint32(c)*960 + uint32(c>>16)
	return seq, ts
}

// buildNonce builds a domain-separated 12-byte nonce from RTP header fields.
// domain=1 is used for AEAD control packets; domain=0 for ChaCha20-XOR WG data.
func buildNonce(ssrc uint32, seq uint16, ts uint32, domain byte) [WrapNonceLen]byte {
	var n [WrapNonceLen]byte
	binary.BigEndian.PutUint32(n[0:4], ssrc)
	binary.BigEndian.PutUint16(n[4:6], seq)
	n[6] = domain
	binary.BigEndian.PutUint32(n[8:12], ts)
	return n
}

// IsRTPPacket returns true if wire starts with an RTP v2 OPUS (PT=111) header.
func IsRTPPacket(wire []byte) bool {
	return len(wire) >= RTPHeaderLen+1 && (wire[0]>>6) == 2 && (wire[1]&0x7F) == RTPPayloadType
}

// IsControlPacket returns true if wire is an RTP OPUS control packet (marker bit M=1).
func IsControlPacket(wire []byte) bool {
	return IsRTPPacket(wire) && (wire[1]&0x80) != 0
}

// IsWireGuardPacket reports whether p has a valid WireGuard message type header.
func IsWireGuardPacket(p []byte) bool {
	return len(p) >= 32 && p[0] >= 1 && p[0] <= 4 && p[1] == 0 && p[2] == 0 && p[3] == 0
}

func writeRTPHeader(dst []byte, marker bool, pt uint8, seq uint16, ts, ssrc uint32) {
	dst[0] = 0x80 | 0x20 // V=2, P=1
	byte1 := pt & 0x7F
	if marker {
		byte1 |= 0x80
	}
	dst[1] = byte1
	binary.BigEndian.PutUint16(dst[2:4], seq)
	binary.BigEndian.PutUint32(dst[4:8], ts)
	binary.BigEndian.PutUint32(dst[8:12], ssrc)
}

func randomPadLen(maxPad int) int {
	if maxPad <= 0 {
		return 0
	}
	if maxPad > 254 {
		maxPad = 254
	}
	return mathrand.IntN(maxPad)
}

func fillRandomPad(dst []byte) {
	for i := 0; i < len(dst); i += 8 {
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], mathrand.Uint64())
		copy(dst[i:], tmp[:])
	}
}

func stripRTPHeaderAndPadding(wire []byte) (ssrc uint32, seq uint16, ts uint32, body []byte, err error) {
	if len(wire) < RTPHeaderLen+1 {
		return 0, 0, 0, nil, errors.New("obfs: packet too short")
	}
	if (wire[0] >> 6) != 2 {
		return 0, 0, 0, nil, errors.New("obfs: not RTP v2")
	}
	if (wire[1] & 0x7F) != RTPPayloadType {
		return 0, 0, 0, nil, errors.New("obfs: unexpected payload type")
	}
	seq = binary.BigEndian.Uint16(wire[2:4])
	ts = binary.BigEndian.Uint32(wire[4:8])
	ssrc = binary.BigEndian.Uint32(wire[8:12])
	payloadEnd := len(wire)
	if wire[0]&0x20 != 0 {
		padLen := int(wire[len(wire)-1])
		if padLen == 0 || padLen > payloadEnd-RTPHeaderLen {
			return 0, 0, 0, nil, fmt.Errorf("obfs: invalid padding length %d", padLen)
		}
		payloadEnd -= padLen
	}
	if payloadEnd <= RTPHeaderLen {
		return 0, 0, 0, nil, errors.New("obfs: empty payload")
	}
	return ssrc, seq, ts, wire[RTPHeaderLen:payloadEnd], nil
}

func allocWireBuf(dst []byte, size int) []byte {
	if cap(dst) >= size {
		return dst[:size]
	}
	return make([]byte, size)
}

// SealControl wraps a control message into an RTP M=1 ChaCha20-Poly1305 packet.
func SealControl(dst, key, payload []byte, cfg *ObfsConfig, state *ObfsState) ([]byte, error) {
	if len(key) != WrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes (got %d)", WrapKeyLen, len(key))
	}
	if len(payload) == 0 {
		return nil, errors.New("obfs: empty control payload")
	}
	seq, ts := state.nextSeqTs()
	nonce := buildNonce(cfg.SSRC, seq, ts, 0x01)
	maxPad := cfg.PaddingMax
	if maxPad > 0 && maxPad < ControlPaddingMax {
		maxPad = ControlPaddingMax
	}
	padRand := randomPadLen(maxPad)
	padTotal := padRand + 1
	outLen := RTPHeaderLen + len(payload) + chacha20poly1305.Overhead + padTotal
	out := allocWireBuf(dst, outLen)
	writeRTPHeader(out, true, cfg.PayloadType, seq, ts, cfg.SSRC)

	aead, err := getAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("obfs: cipher init: %w", err)
	}
	sealed := aead.Seal(out[RTPHeaderLen:RTPHeaderLen], nonce[:], payload, out[:RTPHeaderLen])
	padStart := RTPHeaderLen + len(sealed)
	if padRand > 0 {
		fillRandomPad(out[padStart : padStart+padRand])
	}
	out[outLen-1] = byte(padTotal)
	return out, nil
}

// OpenControl verifies and decrypts an RTP M=1 ChaCha20-Poly1305 control packet into dst.
func OpenControl(key, wire, dst []byte) (int, error) {
	if len(key) != WrapKeyLen {
		return 0, fmt.Errorf("obfs: key must be %d bytes (got %d)", WrapKeyLen, len(key))
	}
	if !IsControlPacket(wire) {
		return 0, errors.New("obfs: not a control packet")
	}
	ssrc, seq, ts, body, err := stripRTPHeaderAndPadding(wire)
	if err != nil {
		return 0, err
	}
	if len(body) <= chacha20poly1305.Overhead {
		return 0, errors.New("obfs: no control payload")
	}
	if len(body)-chacha20poly1305.Overhead > len(dst) {
		return 0, errors.New("obfs: dst buffer too small")
	}
	nonce := buildNonce(ssrc, seq, ts, 0x01)
	aead, err := getAEAD(key)
	if err != nil {
		return 0, fmt.Errorf("obfs: cipher init: %w", err)
	}
	plain, err := aead.Open(dst[:0], nonce[:], body, wire[:RTPHeaderLen])
	if err != nil {
		return 0, fmt.Errorf("obfs: auth: %w", err)
	}
	return len(plain), nil
}

func dataMaskLen(payloadLen int) int {
	if payloadLen <= SmallPacketThreshold {
		return payloadLen
	}
	return HeaderMaskLen
}

// MaskData masks an already-authenticated WireGuard packet with an RTP M=0 header
// and ChaCha20 XOR stream cipher, avoiding double AEAD/Poly1305 overhead.
// Large packets only mask the leading HeaderMaskLen bytes because the remaining
// WireGuard Type 4 payload is already ChaCha20-Poly1305 ciphertext.
func MaskData(dst, key, wgPacket []byte, cfg *ObfsConfig, state *ObfsState) ([]byte, error) {
	if len(key) != WrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes (got %d)", WrapKeyLen, len(key))
	}
	if len(wgPacket) == 0 {
		return nil, errors.New("obfs: empty data payload")
	}
	seq, ts := state.nextSeqTs()
	nonce := buildNonce(cfg.SSRC, seq, ts, 0x00)
	maxPad := cfg.PaddingMax
	if len(wgPacket) < SmallPacketThreshold && maxPad < SmallPacketPaddingMax {
		maxPad = SmallPacketPaddingMax
	}
	padRand := randomPadLen(maxPad)
	padTotal := padRand + 1
	outLen := RTPHeaderLen + len(wgPacket) + padTotal
	out := allocWireBuf(dst, outLen)
	writeRTPHeader(out, false, cfg.PayloadType, seq, ts, cfg.SSRC)

	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce[:])
	if err != nil {
		return nil, fmt.Errorf("obfs: stream init: %w", err)
	}
	maskLen := dataMaskLen(len(wgPacket))
	stream.XORKeyStream(out[RTPHeaderLen:RTPHeaderLen+maskLen], wgPacket[:maskLen])
	if maskLen < len(wgPacket) {
		copy(out[RTPHeaderLen+maskLen:RTPHeaderLen+len(wgPacket)], wgPacket[maskLen:])
	}
	padStart := RTPHeaderLen + len(wgPacket)
	if padRand > 0 {
		fillRandomPad(out[padStart : padStart+padRand])
	}
	out[outLen-1] = byte(padTotal)
	return out, nil
}

// UnmaskData strips the RTP M=0 header and padding and unmasks the payload into dst.
func UnmaskData(key, wire, dst []byte) (int, error) {
	if len(key) != WrapKeyLen {
		return 0, fmt.Errorf("obfs: key must be %d bytes (got %d)", WrapKeyLen, len(key))
	}
	if IsControlPacket(wire) {
		return 0, errors.New("obfs: unexpected control packet in data path")
	}
	ssrc, seq, ts, body, err := stripRTPHeaderAndPadding(wire)
	if err != nil {
		return 0, err
	}
	if len(body) > len(dst) {
		return 0, errors.New("obfs: dst buffer too small")
	}
	nonce := buildNonce(ssrc, seq, ts, 0x00)
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce[:])
	if err != nil {
		return 0, fmt.Errorf("obfs: stream init: %w", err)
	}
	maskLen := dataMaskLen(len(body))
	stream.XORKeyStream(dst[:maskLen], body[:maskLen])
	if maskLen < len(body) {
		copy(dst[maskLen:len(body)], body[maskLen:])
	}
	return len(body), nil
}
