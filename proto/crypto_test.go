package proto

import (
	"bytes"
	"testing"
)

func TestHandshake1RTTAndDataSealOpenZeroReplay(t *testing.T) {
	obfsStr, err := GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	obfsKey, err := ParseObfsKey(obfsStr)
	if err != nil {
		t.Fatal(err)
	}
	srvPriv, srvPub, err := GenerateRawX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cliPriv, cliPub, err := GenerateRawX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cliEphPriv, cliEphPub, err := GenerateRawX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srvEphPriv, srvEphPub, err := GenerateRawX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}

	const sid = "cake-session-0123456789"
	helloPayload, err := FormatClientHello(sid, 3, 7, cliPriv[:], srvPub[:], cliEphPub[:], PreferredCipherCaps())
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewControlConfig()
	ctrlWire, err := SealControl(nil, obfsKey, helloPayload, cfg)
	if err != nil {
		t.Fatal(err)
	}
	openedHello, err := OpenControl(obfsKey, ctrlWire, make([]byte, 2048))
	if err != nil {
		t.Fatal(err)
	}
	parsedHello, ok := ParseClientHello(openedHello)
	if !ok || parsedHello.SessionID != sid || parsedHello.WorkerSlot != 3 || parsedHello.WorkerAttempt != 7 {
		t.Fatalf("parsedHello = %+v, ok=%v", parsedHello, ok)
	}

	srvKeys, err := VerifyAndDeriveServerSession(parsedHello, srvPriv[:], srvEphPriv[:], obfsKey, cliPub[:])
	if err != nil {
		t.Fatal(err)
	}
	okPayload, err := FormatServerHelloOK(srvKeys.Cipher, srvEphPub[:])
	if err != nil {
		t.Fatal(err)
	}
	chosenCipher, sEph, ok := ParseServerHelloOK(okPayload)
	if !ok {
		t.Fatal("ParseServerHelloOK failed")
	}
	cliKeys, err := DeriveClientSession(chosenCipher, cliPriv[:], cliEphPriv[:], srvPub[:], sEph, obfsKey, sid)
	if err != nil {
		t.Fatal(err)
	}
	if srvKeys != cliKeys {
		t.Fatal("derived session keys mismatch between client and server")
	}

	cliCipher, err := NewWorkerCipher(cliKeys, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	srvCipher, err := NewWorkerCipher(srvKeys, 3, false)
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 0, DefaultPacketBufSize)
	plain := []byte("cake-single-pass-payload-0123456789")
	wireWithHeadroom, err := SealDataInto(buf, HeadroomBytes, cliCipher, plain)
	if err != nil {
		t.Fatal(err)
	}
	rtpWire := wireWithHeadroom[HeadroomBytes:]
	got, gap, err := OpenDataPacket(srvCipher, rtpWire, make([]byte, DefaultPacketBufSize))
	if err != nil || gap != 0 || !bytes.Equal(got, plain) {
		t.Fatalf("OpenDataPacket = (%q, %d, %v), want %q", got, gap, err, plain)
	}
	// Replay must be rejected.
	if _, _, err := OpenDataPacket(srvCipher, rtpWire, make([]byte, DefaultPacketBufSize)); err == nil {
		t.Fatal("replayed packet must be rejected")
	}
}

func TestReplayWindowOutOfOrderAndLossGap(t *testing.T) {
	var rw ReplayWindow
	for _, seq := range []uint32{0, 2, 1, 5} {
		counter, fresh := rw.Check(seq)
		if !fresh {
			t.Fatalf("seq %d unexpectedly stale", seq)
		}
		gap := rw.Accept(counter)
		if seq == 5 && gap != 2 {
			t.Fatalf("gap at seq 5 = %d, want 2 (seqs 3,4 skipped)", gap)
		}
	}
	if _, fresh := rw.Check(2); fresh {
		t.Fatal("duplicate seq 2 must be rejected")
	}
	// Delayed packet 3 arrives after 5 and must be accepted.
	if c, fresh := rw.Check(3); !fresh || c != 3 {
		t.Fatalf("delayed seq 3 check = (%d, %v)", c, fresh)
	}
}

func TestCipherNegotiationRequiresHardwareAESOnBothSides(t *testing.T) {
	cases := []struct {
		name     string
		clientHW bool
		serverHW bool
		want     uint8
	}{
		{"both_hw_aes", true, true, CipherAES128GCM},
		{"client_no_hw_aes", false, true, CipherChaCha20Poly1305},
		{"server_no_hw_aes", true, false, CipherChaCha20Poly1305},
		{"neither_hw_aes", false, false, CipherChaCha20Poly1305},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := NegotiateCipher(CipherCapsForHardware(tc.clientHW), CipherCapsForHardware(tc.serverHW))
			if got != tc.want {
				t.Fatalf("NegotiateCipher(clientHW=%v, serverHW=%v) = %s, want %s",
					tc.clientHW, tc.serverHW, CipherName(got), CipherName(tc.want))
			}
		})
	}
}

func TestHandshakeSelectsChaCha20WhenClientHasNoHardwareAES(t *testing.T) {
	obfsStr, _ := GenerateObfsKey()
	obfsKey, _ := ParseObfsKey(obfsStr)
	srvPriv, srvPub, _ := GenerateRawX25519KeyPair()
	cliPriv, cliPub, _ := GenerateRawX25519KeyPair()
	_, cliEphPub, _ := GenerateRawX25519KeyPair()
	srvEphPriv, _, _ := GenerateRawX25519KeyPair()

	helloBytes, err := FormatClientHello(
		"cake-session-noaes-01", 1, 1,
		cliPriv[:], srvPub[:], cliEphPub[:],
		CipherCapsForHardware(false),
	)
	if err != nil {
		t.Fatal(err)
	}
	hello, ok := ParseClientHello(helloBytes)
	if !ok {
		t.Fatal("ParseClientHello failed")
	}
	srvKeys, err := VerifyAndDeriveServerSession(hello, srvPriv[:], srvEphPriv[:], obfsKey, cliPub[:])
	if err != nil {
		t.Fatal(err)
	}
	if srvKeys.Cipher != CipherChaCha20Poly1305 {
		t.Fatalf("expected ChaCha20-Poly1305 fallback when client lacks HW AES, got %s", CipherName(srvKeys.Cipher))
	}
}

func BenchmarkSealOpenDataZeroAlloc(b *testing.B) {
	var keys SessionKeys
	keys.Cipher = CipherAES128GCM
	if !HardwareAESAvailable() {
		keys.Cipher = CipherChaCha20Poly1305
	}
	cli, _ := NewWorkerCipher(keys, 1, true)
	srv, _ := NewWorkerCipher(keys, 1, false)
	payload := make([]byte, 1300)
	wireDst := make([]byte, 0, DefaultPacketBufSize)
	plainDst := make([]byte, DefaultPacketBufSize)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w, err := SealDataInto(wireDst[:0], HeadroomBytes, cli, payload)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := OpenDataPacket(srv, w[HeadroomBytes:], plainDst); err != nil {
			b.Fatal(err)
		}
	}
}
