package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"cake-net/proto"
)

func testClientObfsKey(t *testing.T) []byte {
	t.Helper()
	encoded, err := proto.GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := proto.ParseObfsKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testClientServerProfile(t *testing.T, obfsKey []byte) (proto.ClientProfile, []byte, []byte) {
	t.Helper()
	srvPrivB64, srvPubB64, err := proto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cliPrivB64, cliPubB64, err := proto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srvPriv, err := proto.ValidateX25519Key(srvPrivB64)
	if err != nil {
		t.Fatal(err)
	}
	cliPub, err := proto.ValidateX25519Key(cliPubB64)
	if err != nil {
		t.Fatal(err)
	}
	prof := proto.ClientProfile{
		Host:             "127.0.0.1",
		Port:             56000,
		ServerPublicKey:  srvPubB64,
		ClientPrivateKey: cliPrivB64,
		Address:          "10.66.66.2/32",
	}
	return prof, srvPriv, cliPub
}

func TestAuthenticateSessionRetryAndDeriveKeys(t *testing.T) {
	key := testClientObfsKey(t)
	wrongKey := testClientObfsKey(t)
	profile, srvPriv, cliPub := testClientServerProfile(t, key)
	_, sEphPub, _ := proto.GenerateRawX25519KeyPair()

	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	helloReceived := make(chan proto.ClientHello, 2)
	go func() {
		buf := make([]byte, proto.DefaultPacketBufSize)
		plain := make([]byte, proto.DefaultPacketBufSize)
		for i := 0; i < 2; i++ {
			n, remote, err := serverConn.ReadFrom(buf)
			if err != nil {
				return
			}
			opened, openErr := proto.OpenControl(key, buf[:n], plain)
			if openErr != nil {
				continue
			}
			hello, ok := proto.ParseClientHello(opened)
			if !ok {
				continue
			}
			helloReceived <- hello
			if i == 0 {
				_, _ = serverConn.WriteTo([]byte("garbage"), remote)
				bad, _ := proto.SealControl(nil, wrongKey, []byte("bad"), proto.NewControlConfig())
				_, _ = serverConn.WriteTo(bad, remote)
				continue
			}
			okBytes, _ := proto.FormatServerHelloOK(proto.CipherAES128GCM, sEphPub[:])
			okReply, _ := proto.SealControl(nil, key, okBytes, proto.NewControlConfig())
			_, _ = serverConn.WriteTo(okReply, remote)
		}
	}()

	keys, err := AuthenticateSession(
		context.Background(),
		clientConn,
		serverConn.LocalAddr(),
		key,
		profile,
		"transport-session-0001",
		3,
		5,
	)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	if keys.Cipher != proto.CipherAES128GCM {
		t.Fatalf("Cipher = %d, want AES-128-GCM", keys.Cipher)
	}
	got := <-helloReceived
	if got.WorkerSlot != 3 || got.WorkerAttempt != 5 || string(got.ClientPub[:]) != string(cliPub) || len(srvPriv) == 0 {
		t.Fatalf("unexpected hello: %+v", got)
	}
}

func TestAuthenticateSessionStopsOnCancel(t *testing.T) {
	key := testClientObfsKey(t)
	profile, _, _ := testClientServerProfile(t, key)
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	received := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, proto.DefaultPacketBufSize)
		if _, _, err := serverConn.ReadFrom(buf); err == nil {
			close(received)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := AuthenticateSession(ctx, clientConn, serverConn.LocalAddr(), key, profile, "transport-session-0001", 1, 1)
		done <- err
	}()

	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("server did not receive hello")
	}
	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled AuthenticateSession succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled AuthenticateSession kept waiting")
	}
}

func TestAuthenticateSessionRejectsInvalidSessionID(t *testing.T) {
	key := testClientObfsKey(t)
	profile, _, _ := testClientServerProfile(t, key)
	_, err := AuthenticateSession(context.Background(), nil, nil, key, profile, "short", 1, 1)
	if err == nil || !strings.Contains(err.Error(), "FATAL_TRANSPORT") {
		t.Fatalf("expected FATAL_TRANSPORT for invalid args, got %v", err)
	}
}

func TestTransportSessionNormalization(t *testing.T) {
	generated := newTransportSession()
	if normalizeTransportSession(generated) != generated {
		t.Fatalf("generated transport session is invalid: %q", generated)
	}
	if normalizeTransportSession("short") != "" {
		t.Fatal("invalid transport session accepted")
	}
}
