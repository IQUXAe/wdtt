package proto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func testObfsKey(t *testing.T, label string) []byte {
	t.Helper()
	raw, err := GenerateObfsKey()
	if err != nil {
		t.Fatalf("%s: GenerateObfsKey: %v", label, err)
	}
	key, err := ParseObfsKey(raw)
	if err != nil {
		t.Fatalf("%s: ParseObfsKey: %v", label, err)
	}
	return key
}

func TestGenerateAndParseObfsKey(t *testing.T) {
	encoded, err := GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseObfsKey(encoded)
	if err != nil || len(decoded) != WrapKeyLen {
		t.Fatalf("ParseObfsKey failed: len=%d err=%v", len(decoded), err)
	}
	encoded2, err := GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	if encoded == encoded2 {
		t.Fatal("distinct GenerateObfsKey calls returned identical keys")
	}

	for _, candidate := range []string{
		hex.EncodeToString(decoded),
		base64.StdEncoding.EncodeToString(decoded),
		base64.RawStdEncoding.EncodeToString(decoded),
		base64.URLEncoding.EncodeToString(decoded),
	} {
		got, err := ParseObfsKey(candidate)
		if err != nil || !bytes.Equal(got, decoded) {
			t.Fatalf("ParseObfsKey(%q) failed: err=%v", candidate, err)
		}
	}

	for _, invalid := range []string{"", "short", "%%%%", hex.EncodeToString(decoded[:16])} {
		if _, err := ParseObfsKey(invalid); err == nil {
			t.Fatalf("ParseObfsKey(%q) succeeded", invalid)
		}
	}
}

func TestControlSealOpenRoundTripAndTamperRejection(t *testing.T) {
	key := testObfsKey(t, "control")
	cfg := NewObfsConfig()
	state := NewObfsState()
	payload := []byte("H1:abcdef0123456789:W1:1:1")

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
	wrongKey := testObfsKey(t, "wrong")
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
	key := testObfsKey(t, "data")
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
	key := testObfsKey(t, "pad")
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

func TestMaskUnmaskLargePacketHeaderOnlyAndSmallPacketFull(t *testing.T) {
	key := testObfsKey(t, "partial-mask")
	wrongKey := testObfsKey(t, "wrong-partial-mask")
	cfg := &ObfsConfig{SSRC: 0xAABBCCDD, PayloadType: RTPPayloadType, PaddingMax: 0}
	state := NewObfsState()

	largeWG := make([]byte, 1280)
	binary.LittleEndian.PutUint32(largeWG[:4], 4)
	for i := 4; i < len(largeWG); i++ {
		largeWG[i] = byte(i*7 + 3)
	}

	wireLarge, err := MaskData(nil, key, largeWG, cfg, state)
	if err != nil {
		t.Fatalf("MaskData large: %v", err)
	}
	wirePayload := wireLarge[RTPHeaderLen : len(wireLarge)-1]
	if bytes.Equal(wirePayload[:HeaderMaskLen], largeWG[:HeaderMaskLen]) {
		t.Fatal("leading header bytes were not masked")
	}
	if !bytes.Equal(wirePayload[HeaderMaskLen:], largeWG[HeaderMaskLen:]) {
		t.Fatal("encrypted WireGuard tail was unnecessarily modified")
	}

	out := make([]byte, 2048)
	n, err := UnmaskData(key, wireLarge, out)
	if err != nil || !bytes.Equal(out[:n], largeWG) {
		t.Fatalf("large round trip failed: n=%d err=%v", n, err)
	}

	wn, err := UnmaskData(wrongKey, wireLarge, out)
	if err == nil && IsWireGuardPacket(out[:wn]) {
		t.Fatal("wrong key produced valid WireGuard header")
	}

	handshake := make([]byte, 148)
	binary.LittleEndian.PutUint32(handshake[:4], 1)
	for i := 4; i < len(handshake); i++ {
		handshake[i] = byte(i + 11)
	}
	wireSmall, err := MaskData(nil, key, handshake, cfg, state)
	if err != nil {
		t.Fatalf("MaskData small: %v", err)
	}
	padLen := int(wireSmall[len(wireSmall)-1])
	smallWirePayload := wireSmall[RTPHeaderLen : len(wireSmall)-padLen]
	if bytes.Equal(smallWirePayload[HeaderMaskLen:], handshake[HeaderMaskLen:]) {
		t.Fatal("small packet tail should be masked in full")
	}
	n, err = UnmaskData(key, wireSmall, out)
	if err != nil || !bytes.Equal(out[:n], handshake) {
		t.Fatalf("small round trip failed: n=%d err=%v", n, err)
	}
}

func TestMaskDataUsesCompactPaddingOnLargePackets(t *testing.T) {
	key := testObfsKey(t, "compact-pad")
	cfg := NewObfsConfig()
	state := NewObfsState()
	large := make([]byte, 1280)
	large[0] = 4

	for i := 0; i < 64; i++ {
		wire, err := MaskData(nil, key, large, cfg, state)
		if err != nil {
			t.Fatal(err)
		}
		maxExpected := len(large) + RTPHeaderLen + DefaultPaddingMax
		if len(wire) > maxExpected {
			t.Fatalf("large packet padded len = %d > %d", len(wire), maxExpected)
		}
	}
}

func TestPacketBufPoolAndWGKeyConversions(t *testing.T) {
	buf := GetPacketBuf(1500)
	if len(buf) != 1500 || cap(buf) < DefaultPacketBufSize {
		t.Fatalf("unexpected GetPacketBuf(1500): len=%d cap=%d", len(buf), cap(buf))
	}
	PutPacketBuf(buf)

	raw := bytes.Repeat([]byte{0x42}, wgKeyLen)
	b64 := base64.StdEncoding.EncodeToString(raw)
	hexKey, err := WGKeyToHex(b64)
	if err != nil || len(hexKey) != 64 {
		t.Fatalf("WGKeyToHex: hex=%q err=%v", hexKey, err)
	}
	roundTrip, err := WGHexToBase64(hexKey)
	if err != nil || roundTrip != b64 {
		t.Fatalf("WGHexToBase64 = %q, want %q (err=%v)", roundTrip, b64, err)
	}
	if _, err := WGHexToBase64("abcd"); err == nil {
		t.Fatal("WGHexToBase64 accepted short hex")
	}
}

func BenchmarkMaskData1280(b *testing.B) {
	key, _ := ParseObfsKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	cfg := &ObfsConfig{SSRC: 0x11223344, PayloadType: RTPPayloadType, PaddingMax: DefaultPaddingMax}
	state := NewObfsState()
	pkt := make([]byte, 1280)
	pkt[0] = 4
	dst := make([]byte, 2048)

	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := MaskData(dst[:0], key, pkt, cfg, state)
		if err != nil {
			b.Fatal(err)
		}
		dst = out[:0]
	}
}

func BenchmarkUnmaskData1280(b *testing.B) {
	key, _ := ParseObfsKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	cfg := &ObfsConfig{SSRC: 0x11223344, PayloadType: RTPPayloadType, PaddingMax: DefaultPaddingMax}
	state := NewObfsState()
	pkt := make([]byte, 1280)
	pkt[0] = 4
	wire, _ := MaskData(nil, key, pkt, cfg, state)
	dst := make([]byte, 2048)

	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := UnmaskData(key, wire, dst); err != nil {
			b.Fatal(err)
		}
	}
}
