package proto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDeriveWrapKeyIsDeterministicAndUniquePerPassword(t *testing.T) {
	k1, err := DeriveWrapKey("alpha-secret")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DeriveWrapKey("alpha-secret")
	if err != nil {
		t.Fatal(err)
	}
	k3, err := DeriveWrapKey("beta-secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != WrapKeyLen || !bytes.Equal(k1, k2) {
		t.Fatalf("DeriveWrapKey not deterministic: len=%d", len(k1))
	}
	if bytes.Equal(k1, k3) {
		t.Fatal("distinct passwords produced identical keys")
	}
	if _, err := DeriveWrapKey(""); err == nil {
		t.Fatal("empty password must fail")
	}
}

func TestControlSealOpenRoundTripAndTamperRejection(t *testing.T) {
	key, err := DeriveWrapKey("control-test-password")
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewObfsConfig()
	state := NewObfsState()
	payload := []byte("GETCONF:9000|dev1|control-test-password")

	wire, err := SealControl(nil, key, payload, cfg, state)
	if err != nil {
		t.Fatalf("SealControl: %v", err)
	}
	if !IsRTPPacket(wire) || !IsControlPacket(wire) {
		t.Fatalf("sealed packet missing RTP control header: %x", wire[:2])
	}
	if wire[1] != 0x80|RTPPayloadType {
		t.Fatalf("wire[1] = %#x, want %#x", wire[1], 0x80|RTPPayloadType)
	}

	out := make([]byte, 2048)
	n, err := OpenControl(key, wire, out)
	if err != nil {
		t.Fatalf("OpenControl: %v", err)
	}
	if !bytes.Equal(out[:n], payload) {
		t.Fatalf("OpenControl = %q, want %q", out[:n], payload)
	}

	// Wrong key must fail authentication.
	wrongKey, _ := DeriveWrapKey("wrong-password")
	if _, err := OpenControl(wrongKey, wire, out); err == nil {
		t.Fatal("OpenControl accepted wrong key")
	}

	// Tampered header (AAD) or body must fail authentication.
	tampered := append([]byte(nil), wire...)
	tampered[13] ^= 0x01
	if _, err := OpenControl(key, tampered, out); err == nil {
		t.Fatal("OpenControl accepted tampered ciphertext")
	}

	tamperedHeader := append([]byte(nil), wire...)
	tamperedHeader[3] ^= 0x01
	if _, err := OpenControl(key, tamperedHeader, out); err == nil {
		t.Fatal("OpenControl accepted tampered RTP header")
	}
}

func TestMaskUnmaskDataRoundTripAndZeroAEADOverhead(t *testing.T) {
	key, err := DeriveWrapKey("data-test-password")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ObfsConfig{SSRC: 0x11223344, PayloadType: RTPPayloadType, PaddingMax: 0}
	state := NewObfsState()

	wgData := make([]byte, 256)
	wgData[0] = 4 // WireGuard transport data
	for i := 4; i < len(wgData); i++ {
		wgData[i] = byte(i)
	}

	wire, err := MaskData(nil, key, wgData, cfg, state)
	if err != nil {
		t.Fatalf("MaskData: %v", err)
	}
	if !IsRTPPacket(wire) || IsControlPacket(wire) {
		t.Fatalf("masked data packet has wrong header flags: %x", wire[:2])
	}
	// With PaddingMax=0 and len >= 180, overhead must be 12 (RTP) + 1 (padLen) = 13 bytes (no 16B Poly1305 tag).
	if len(wire) != len(wgData)+RTPHeaderLen+1 {
		t.Fatalf("masked length = %d, want %d (expected zero AEAD tag overhead)", len(wire), len(wgData)+RTPHeaderLen+1)
	}
	if bytes.Contains(wire, wgData[4:36]) {
		t.Fatal("plaintext leaked unmasked into wire payload")
	}

	out := make([]byte, 2048)
	n, err := UnmaskData(key, wire, out)
	if err != nil {
		t.Fatalf("UnmaskData: %v", err)
	}
	if !bytes.Equal(out[:n], wgData) || !IsWireGuardPacket(out[:n]) {
		t.Fatalf("UnmaskData mismatch (len=%d)", n)
	}

	// Control packet must be rejected by UnmaskData and data packet by OpenControl.
	if _, err := OpenControl(key, wire, out); err == nil {
		t.Fatal("OpenControl accepted data packet")
	}
	ctrl, err := SealControl(nil, key, []byte{KeepaliveByte}, cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmaskData(key, ctrl, out); err == nil {
		t.Fatal("UnmaskData accepted control packet")
	}
}

func TestMaskDataAppliesSmallPacketPaddingAndRejectsInvalidPadding(t *testing.T) {
	key, _ := DeriveWrapKey("pad-test-password")
	cfg := NewObfsConfig()
	state := NewObfsState()
	smallWG := make([]byte, 92) // WireGuard handshake response
	smallWG[0] = 2

	wire, err := MaskData(nil, key, smallWG, cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	maxExpected := len(smallWG) + RTPHeaderLen + SmallPacketPaddingMax + 1
	if len(wire) < len(smallWG)+RTPHeaderLen+1 || len(wire) > maxExpected {
		t.Fatalf("padded length = %d outside [%d, %d]", len(wire), len(smallWG)+RTPHeaderLen+1, maxExpected)
	}
	out := make([]byte, 2048)
	n, err := UnmaskData(key, wire, out)
	if err != nil || !bytes.Equal(out[:n], smallWG) {
		t.Fatalf("round trip failed: n=%d err=%v", n, err)
	}

	// Bad padding length must fail cleanly.
	bad := append([]byte(nil), wire...)
	bad[len(bad)-1] = 0
	if _, err := UnmaskData(key, bad, out); err == nil {
		t.Fatal("accepted zero padding length")
	}
	bad[len(bad)-1] = 250
	if _, err := UnmaskData(key, bad, out); err == nil {
		t.Fatal("accepted oversized padding length")
	}

	// Sequence & timestamp increment monotonically across calls.
	seq1 := binary.BigEndian.Uint16(wire[2:4])
	wire2, _ := MaskData(nil, key, smallWG, cfg, state)
	seq2 := binary.BigEndian.Uint16(wire2[2:4])
	if seq2 != seq1+1 {
		t.Fatalf("RTP sequence = %d -> %d, want +1", seq1, seq2)
	}
}
