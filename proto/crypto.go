package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
)

const (
	// HeadroomBytes reserves space ahead of the RTP header for TURN ChannelData framing.
	HeadroomBytes = 4
	// RTPHeaderLen is the fixed RTP v2 header size on every wire packet.
	RTPHeaderLen = 12
	// RTPPayloadType is dynamic PT=111 (OPUS) used for DPI normalization.
	RTPPayloadType uint8 = 111
	// SeqFieldLen is the 4-byte masked packet counter carried after RTPHeaderLen.
	SeqFieldLen = 4
	// AEADTagLen is the 16-byte authentication tag for AES-128-GCM and ChaCha20-Poly1305.
	AEADTagLen = 16
	// DefaultPaddingMax caps random RTP padding on large data packets.
	DefaultPaddingMax = 4
	// SmallPacketPaddingMax masks fixed-size handshakes and small control packets.
	SmallPacketPaddingMax = 32
	// SmallPacketThreshold applies wider padding below this plaintext byte size.
	SmallPacketThreshold = 180
	// MaxWireOverhead is the worst-case framing overhead added around plaintext.
	MaxWireOverhead = HeadroomBytes + RTPHeaderLen + SeqFieldLen + AEADTagLen + SmallPacketPaddingMax + 1

	CipherAES128GCM        uint8 = 1
	CipherChaCha20Poly1305 uint8 = 2

	DirectionC2S uint8 = 0
	DirectionS2C uint8 = 1
)

// HardwareAESAvailable reports whether this CPU has fast hardware AES instructions.
func HardwareAESAvailable() bool {
	return cpu.X86.HasAES || cpu.ARM64.HasAES
}

// CipherName returns the human-readable name of a negotiated AEAD cipher suite.
func CipherName(suite uint8) string {
	if suite == CipherAES128GCM {
		return "AES-128-GCM"
	}
	return "ChaCha20-Poly1305"
}

// CipherCapsForHardware returns the advertised cipher bitmask for a device based
// on whether it has native hardware AES instructions.
func CipherCapsForHardware(hasHardwareAES bool) uint8 {
	if hasHardwareAES {
		return CipherAES128GCM | CipherChaCha20Poly1305
	}
	return CipherChaCha20Poly1305
}

// PreferredCipherCaps returns this host's supported cipher bitmask, advertising
// AES-128-GCM only when hardware AES is present locally so AES is selected only
// when BOTH client and server support hardware AES.
func PreferredCipherCaps() uint8 {
	return CipherCapsForHardware(HardwareAESAvailable())
}

// NegotiateCipher selects AES-128-GCM only when both peers support hardware AES,
// otherwise choosing ChaCha20-Poly1305.
func NegotiateCipher(clientCaps, serverCaps uint8) uint8 {
	both := clientCaps & serverCaps
	if both&CipherAES128GCM != 0 {
		return CipherAES128GCM
	}
	return CipherChaCha20Poly1305
}

// SessionKeys holds symmetric session secrets shared across all workers of one Cake session.
type SessionKeys struct {
	Cipher uint8
	KeyC2S [32]byte
	KeyS2C [32]byte
	KeyHdr [16]byte
}

// WorkerCipher owns pre-initialized ciphers and sequence/replay state for one worker path.
type WorkerCipher struct {
	suite      uint8
	workerSlot uint16
	txDir      uint8
	rxDir      uint8
	txAEAD     cipher.AEAD
	rxAEAD     cipher.AEAD
	hdrBlock   cipher.Block
	ssrc       uint32
	txSeq      atomic.Uint64
	rxReplay   ReplayWindow

	txMu    sync.Mutex
	txNonce [AEADNonceLen]byte
	txIn    [16]byte
	txOut   [16]byte

	rxMu    sync.Mutex
	rxNonce [AEADNonceLen]byte
	rxIn    [16]byte
	rxOut   [16]byte
}

// NewWorkerCipher constructs a lock-free, zero-allocation data cipher for one worker slot.
func NewWorkerCipher(keys SessionKeys, workerSlot uint16, isClient bool) (*WorkerCipher, error) {
	txKey, rxKey := keys.KeyS2C[:], keys.KeyC2S[:]
	txDir, rxDir := DirectionS2C, DirectionC2S
	if isClient {
		txKey, rxKey = keys.KeyC2S[:], keys.KeyS2C[:]
		txDir, rxDir = DirectionC2S, DirectionS2C
	}
	txAEAD, err := newDataAEAD(keys.Cipher, txKey)
	if err != nil {
		return nil, err
	}
	rxAEAD, err := newDataAEAD(keys.Cipher, rxKey)
	if err != nil {
		return nil, err
	}
	hdrBlock, err := aes.NewCipher(keys.KeyHdr[:])
	if err != nil {
		return nil, err
	}
	var ssrcBuf [4]byte
	if _, err := rand.Read(ssrcBuf[:]); err != nil {
		binary.BigEndian.PutUint32(ssrcBuf[:], mathrand.Uint32())
	}
	return &WorkerCipher{
		suite:      keys.Cipher,
		workerSlot: workerSlot,
		txDir:      txDir,
		rxDir:      rxDir,
		txAEAD:     txAEAD,
		rxAEAD:     rxAEAD,
		hdrBlock:   hdrBlock,
		ssrc:       binary.BigEndian.Uint32(ssrcBuf[:]),
	}, nil
}

// CipherSuite returns the negotiated cipher identifier (CipherAES128GCM or CipherChaCha20Poly1305).
func (wc *WorkerCipher) CipherSuite() uint8 {
	if wc == nil {
		return CipherChaCha20Poly1305
	}
	return wc.suite
}

func newDataAEAD(suite uint8, key32 []byte) (cipher.AEAD, error) {
	if suite == CipherAES128GCM {
		block, err := aes.NewCipher(key32[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	if suite == CipherChaCha20Poly1305 {
		return chacha20poly1305.New(key32)
	}
	return nil, fmt.Errorf("cake: unknown cipher suite %d", suite)
}

func putDataNonce(dst *[AEADNonceLen]byte, slot uint16, dir uint8, counter uint64) {
	binary.BigEndian.PutUint16(dst[0:2], slot)
	dst[2] = dir
	dst[3] = 0
	binary.BigEndian.PutUint64(dst[4:12], counter)
}

func headerMask32(block cipher.Block, in, out *[16]byte, rtp []byte) uint32 {
	copy(in[:12], rtp[:12])
	block.Encrypt(out[:], in[:])
	return binary.BigEndian.Uint32(out[:4])
}

// SealDataInto encrypts plaintext in one AEAD pass with RTP AAD and optional
// leading headroom bytes (4B for TURN ChannelData). Zero heap allocations when cap(dst) suffices.
func SealDataInto(dst []byte, headroom int, wc *WorkerCipher, plaintext []byte) ([]byte, error) {
	if wc == nil || len(plaintext) == 0 {
		return nil, errors.New("cake: invalid seal arguments")
	}
	if headroom < 0 {
		headroom = 0
	}
	counter := wc.txSeq.Add(1) - 1
	maxPad := DefaultPaddingMax
	if len(plaintext) < SmallPacketThreshold {
		maxPad = SmallPacketPaddingMax
	} else if len(plaintext) >= 1024 {
		// Keep full-MTU bulk segments at uniform wire size for Linux/Android UDP GSO coalescing.
		maxPad = 0
	}
	padRand := randomPadLen(maxPad)
	padTotal := padRand + 1
	wireLen := RTPHeaderLen + SeqFieldLen + len(plaintext) + AEADTagLen + padTotal
	totalLen := headroom + wireLen
	out := allocWireBuf(dst, totalLen)
	rtp := out[headroom:]

	writeRTPHeader(rtp, false, RTPPayloadType, uint16(counter), uint32(counter*960), wc.ssrc)
	aad := rtp[:RTPHeaderLen+SeqFieldLen]

	wc.txMu.Lock()
	mask := headerMask32(wc.hdrBlock, &wc.txIn, &wc.txOut, rtp[:RTPHeaderLen])
	binary.BigEndian.PutUint32(rtp[RTPHeaderLen:RTPHeaderLen+SeqFieldLen], uint32(counter)^mask)
	putDataNonce(&wc.txNonce, wc.workerSlot, wc.txDir, counter)
	sealed := wc.txAEAD.Seal(rtp[RTPHeaderLen+SeqFieldLen:RTPHeaderLen+SeqFieldLen], wc.txNonce[:], plaintext, aad)
	wc.txMu.Unlock()

	padStart := RTPHeaderLen + SeqFieldLen + len(sealed)
	if padRand > 0 {
		fillRandomPad(rtp[padStart : padStart+padRand])
	}
	rtp[wireLen-1] = byte(padTotal)
	return out[:totalLen], nil
}

// OpenDataPacket authenticates and decrypts one RTP data packet into dst.
// Returns the plaintext slice and skipped sequence gap count (for passive loss tracking).
func OpenDataPacket(wc *WorkerCipher, wire, dst []byte) ([]byte, uint64, error) {
	if wc == nil {
		return nil, 0, errors.New("cake: nil cipher")
	}
	if IsControlPacket(wire) {
		return nil, 0, errors.New("cake: control packet in data path")
	}
	_, _, _, body, err := stripRTPHeaderAndPadding(wire)
	if err != nil {
		return nil, 0, err
	}
	if len(body) <= SeqFieldLen+AEADTagLen {
		return nil, 0, errors.New("cake: packet too short for seq and tag")
	}

	wc.rxMu.Lock()
	mask := headerMask32(wc.hdrBlock, &wc.rxIn, &wc.rxOut, wire[:RTPHeaderLen])
	seq32 := binary.BigEndian.Uint32(body[:SeqFieldLen]) ^ mask
	counter, fresh := wc.rxReplay.Check(seq32)
	if !fresh {
		wc.rxMu.Unlock()
		return nil, 0, errors.New("cake: replay or stale counter")
	}
	aad := wire[:RTPHeaderLen+SeqFieldLen]
	putDataNonce(&wc.rxNonce, wc.workerSlot, wc.rxDir, counter)
	plain, err := wc.rxAEAD.Open(dst[:0], wc.rxNonce[:], body[SeqFieldLen:], aad)
	wc.rxMu.Unlock()
	if err != nil {
		return nil, 0, fmt.Errorf("cake: auth: %w", err)
	}
	gap := wc.rxReplay.Accept(counter)
	return plain, gap, nil
}

var controlAEADCache sync.Map

func getControlAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != ObfsKeyLen {
		return nil, fmt.Errorf("cake: obfs key must be %d bytes (got %d)", ObfsKeyLen, len(key))
	}
	keyStr := string(key)
	if val, ok := controlAEADCache.Load(keyStr); ok {
		return val.(cipher.AEAD), nil
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	controlAEADCache.Store(keyStr, aead)
	return aead, nil
}

// IsRTPPacket returns true if wire starts with an RTP v2 OPUS (PT=111) header.
func IsRTPPacket(wire []byte) bool {
	return len(wire) >= RTPHeaderLen+1 && (wire[0]>>6) == 2 && (wire[1]&0x7F) == RTPPayloadType
}

// IsControlPacket returns true if wire is an RTP OPUS control packet (marker bit M=1).
func IsControlPacket(wire []byte) bool {
	return IsRTPPacket(wire) && (wire[1]&0x80) != 0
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
	if len(wire) < RTPHeaderLen+1 || (wire[0]>>6) != 2 || (wire[1]&0x7F) != RTPPayloadType {
		return 0, 0, 0, nil, errors.New("cake: invalid RTP header")
	}
	seq = binary.BigEndian.Uint16(wire[2:4])
	ts = binary.BigEndian.Uint32(wire[4:8])
	ssrc = binary.BigEndian.Uint32(wire[8:12])
	payloadEnd := len(wire)
	if wire[0]&0x20 != 0 {
		padLen := int(wire[len(wire)-1])
		if padLen == 0 || padLen > payloadEnd-RTPHeaderLen {
			return 0, 0, 0, nil, fmt.Errorf("cake: invalid padding length %d", padLen)
		}
		payloadEnd -= padLen
	}
	if payloadEnd <= RTPHeaderLen {
		return 0, 0, 0, nil, errors.New("cake: empty payload")
	}
	return ssrc, seq, ts, wire[RTPHeaderLen:payloadEnd], nil
}

func allocWireBuf(dst []byte, size int) []byte {
	if cap(dst) >= size {
		return dst[:size]
	}
	return make([]byte, size)
}
