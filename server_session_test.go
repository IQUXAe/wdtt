package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"wdtt.local/proto"
)

func testSessionKey(t *testing.T) []byte {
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

func TestHandleConnHelloKeepaliveAndWireGuardRelay(t *testing.T) {
	wgMock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wgMock.Close()

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	cliConn, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	obfsKey := testSessionKey(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConn(ctx, srvConn, cliConn.LocalAddr(), wgMock.LocalAddr().String(), obfsKey)
	}()

	cfg := proto.NewObfsConfig()
	state := proto.NewObfsState()
	hello, err := proto.FormatHello("session_test_0123456789", proto.Worker{Slot: 1, Attempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	wireHello, err := proto.SealControl(nil, obfsKey, hello, cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cliConn.Write(wireHello); err != nil {
		t.Fatal(err)
	}

	readControl := func() []byte {
		t.Helper()
		buf := make([]byte, 2048)
		out := make([]byte, 2048)
		_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		m, err := proto.OpenControl(obfsKey, buf[:n], out)
		if err != nil {
			t.Fatalf("OpenControl: %v", err)
		}
		return append([]byte(nil), out[:m]...)
	}

	if got := readControl(); !bytes.Equal(got, proto.HelloReplyOK) {
		t.Fatalf("initial reply = %q, want %q", got, proto.HelloReplyOK)
	}

	// Duplicate hello should also yield OK.
	if _, err := cliConn.Write(wireHello); err != nil {
		t.Fatal(err)
	}
	if got := readControl(); !bytes.Equal(got, proto.HelloReplyOK) {
		t.Fatalf("duplicate hello reply = %q, want %q", got, proto.HelloReplyOK)
	}

	// Keepalive ping/pong.
	wireKA, err := proto.SealControl(nil, obfsKey, []byte{proto.KeepaliveByte}, cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cliConn.Write(wireKA); err != nil {
		t.Fatal(err)
	}
	if got := readControl(); !bytes.Equal(got, []byte{proto.KeepaliveByte}) {
		t.Fatalf("keepalive reply = %x, want %x", got, []byte{proto.KeepaliveByte})
	}

	// WireGuard transport data packet uplink + downlink.
	wgPkt := make([]byte, 64)
	binary.LittleEndian.PutUint32(wgPkt[:4], 4)
	wgPkt[16] = 0x5A
	wireData, err := proto.MaskData(nil, obfsKey, wgPkt, cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cliConn.Write(wireData); err != nil {
		t.Fatal(err)
	}

	wgBuf := make([]byte, 256)
	_ = wgMock.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, srcAddr, err := wgMock.ReadFromUDP(wgBuf)
	if err != nil {
		t.Fatalf("wgMock ReadFromUDP: %v", err)
	}
	if !bytes.Equal(wgBuf[:n], wgPkt) {
		t.Fatalf("wgMock got mismatched payload")
	}

	// Downlink reply back from WG to client.
	replyWG := make([]byte, 64)
	binary.LittleEndian.PutUint32(replyWG[:4], 4)
	replyWG[16] = 0xA5
	if _, err := wgMock.WriteToUDP(replyWG, srcAddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	out := make([]byte, 2048)
	_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	dn, err := cliConn.Read(buf)
	if err != nil {
		t.Fatalf("client downlink read: %v", err)
	}
	dm, err := proto.UnmaskData(obfsKey, buf[:dn], out)
	if err != nil || !bytes.Equal(out[:dm], replyWG) {
		t.Fatalf("downlink mismatch: dm=%d err=%v", dm, err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleConn did not exit after cancel")
	}
}

func TestHandleConnDropsWrongKeySilently(t *testing.T) {
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	cliConn, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	serverKey := testSessionKey(t)
	wrongKey := testSessionKey(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConn(ctx, srvConn, cliConn.LocalAddr(), "127.0.0.1:56001", serverKey)
	}()

	hello, _ := proto.FormatHello("session_test_0123456789", proto.Worker{Slot: 1, Attempt: 1})
	wire, _ := proto.SealControl(nil, wrongKey, hello, proto.NewObfsConfig(), proto.NewObfsState())
	_, _ = cliConn.Write(wire)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleConn did not reject wrong key promptly")
	}

	buf := make([]byte, 256)
	_ = cliConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := cliConn.Read(buf); err == nil {
		t.Fatal("server replied to wrong key (expected silent drop)")
	}
}

func TestHandleConnRetiresWhenNewerHelloArrivesOnSameAddr(t *testing.T) {
	wgMock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wgMock.Close()

	listener, err := listenOpportunisticUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, opportunisticUDPListenConfig{
		AcceptFilter: proto.IsControlPacket,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	cliConn, err := net.DialUDP("udp", nil, listener.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	obfsKey := testSessionKey(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go acceptClientLoop(ctx, listener, wgMock.LocalAddr().String(), obfsKey)

	cfg := proto.NewObfsConfig()
	state := proto.NewObfsState()
	const sid = "session_reconnect_012345"

	sendHello := func(attempt uint64) {
		hello, hErr := proto.FormatHello(sid, proto.Worker{Slot: 1, Attempt: attempt})
		if hErr != nil {
			t.Fatal(hErr)
		}
		wire, sErr := proto.SealControl(nil, obfsKey, hello, cfg, state)
		if sErr != nil {
			t.Fatal(sErr)
		}
		if _, wErr := cliConn.Write(wire); wErr != nil {
			t.Fatal(wErr)
		}
	}

	readOK := func() {
		t.Helper()
		buf := make([]byte, 2048)
		out := make([]byte, 2048)
		_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rErr := cliConn.Read(buf)
		if rErr != nil {
			t.Fatalf("read hello OK: %v", rErr)
		}
		m, oErr := proto.OpenControl(obfsKey, buf[:n], out)
		if oErr != nil || !bytes.Equal(out[:m], proto.HelloReplyOK) {
			t.Fatalf("unexpected hello reply: err=%v got=%q", oErr, out[:m])
		}
	}

	sendHello(1)
	readOK()

	// Send newer hello attempt from the exact same client UDP address.
	// Old handleConn retires on the first packet; the retry immediately re-attaches.
	sendHello(2)
	time.Sleep(30 * time.Millisecond)
	sendHello(2)
	readOK()
}
