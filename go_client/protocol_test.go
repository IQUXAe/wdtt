package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"wdtt.local/proto"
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

func TestSendHelloSuccessAndRetryOnDroppedPacket(t *testing.T) {
	key := testClientObfsKey(t)
	wrongKey := testClientObfsKey(t)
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

	helloReceived := make(chan string, 2)
	go func() {
		buf := make([]byte, 2048)
		plain := make([]byte, 2048)
		for i := 0; i < 2; i++ {
			n, remote, err := serverConn.ReadFrom(buf)
			if err != nil {
				return
			}
			m, openErr := proto.OpenControl(key, buf[:n], plain)
			if openErr != nil {
				continue
			}
			helloReceived <- string(plain[:m])
			if i == 0 {
				// First hello dropped; also inject garbage and wrong-key packet that client must ignore.
				_, _ = serverConn.WriteTo([]byte("garbage"), remote)
				bad, _ := proto.SealControl(nil, wrongKey, proto.HelloReplyOK, proto.NewObfsConfig(), proto.NewObfsState())
				_, _ = serverConn.WriteTo(bad, remote)
				continue
			}
			okReply, _ := proto.SealControl(nil, key, proto.HelloReplyOK, proto.NewObfsConfig(), proto.NewObfsState())
			_, _ = serverConn.WriteTo(okReply, remote)
		}
	}()

	err = SendHello(
		context.Background(),
		clientConn,
		serverConn.LocalAddr(),
		key,
		proto.NewObfsConfig(),
		proto.NewObfsState(),
		"transport-session-0001",
		proto.Worker{Slot: 3, Attempt: 5},
	)
	if err != nil {
		t.Fatalf("SendHello: %v", err)
	}
	got := <-helloReceived
	if got != "H1:transport-session-0001:W1:3:5" {
		t.Fatalf("hello payload = %q", got)
	}
}

func TestSendHelloStopsWaitingWhenTransportIsCancelled(t *testing.T) {
	key := testClientObfsKey(t)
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
		buf := make([]byte, 2048)
		if _, _, err := serverConn.ReadFrom(buf); err == nil {
			close(received)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- SendHello(
			ctx,
			clientConn,
			serverConn.LocalAddr(),
			key,
			proto.NewObfsConfig(),
			proto.NewObfsState(),
			"transport-session-0001",
			proto.Worker{Slot: 1, Attempt: 1},
		)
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
			t.Fatal("cancelled SendHello unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled SendHello kept waiting")
	}
}

func TestSendHelloRejectsInvalidSessionOrWorker(t *testing.T) {
	key := testClientObfsKey(t)
	err := SendHello(context.Background(), nil, nil, key, proto.NewObfsConfig(), proto.NewObfsState(), "short", proto.Worker{Slot: 1, Attempt: 1})
	if err == nil || !strings.Contains(err.Error(), "FATAL_TRANSPORT") {
		t.Fatalf("expected FATAL_TRANSPORT for invalid hello args, got %v", err)
	}
}

func TestTransportSessionNormalization(t *testing.T) {
	generated := newTransportSession()
	if normalizeTransportSession(generated) != generated {
		t.Fatalf("generated transport session is invalid: %q", generated)
	}
	if normalizeTransportSession("too-short") != "" {
		t.Fatal("accepted too-short transport session")
	}
	if normalizeTransportSession("bad|transport-session-0001") != "" {
		t.Fatal("accepted delimiter in transport session")
	}
}
