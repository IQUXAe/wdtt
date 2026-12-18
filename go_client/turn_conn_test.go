package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestConnectedUDPConnBatchWriteAndReadLoopback(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	raw, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	conn := newConnectedUDPConn(raw)
	defer conn.Close()

	conn.StartWriteBatch()
	for i := 0; i < 4; i++ {
		if _, err := conn.Write([]byte{byte('a' + i), 'x', 'y'}); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.FlushWriteBatch(); err != nil {
		t.Fatalf("FlushWriteBatch: %v", err)
	}

	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	for i := 0; i < 4; i++ {
		n, _, err := server.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], []byte{byte('a' + i), 'x', 'y'}) {
			t.Fatalf("pkt %d = %q", i, buf[:n])
		}
	}
}

func TestConnectedUDPConnFastChannelDataPath(t *testing.T) {
	turnSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer turnSrv.Close()

	raw, err := net.DialUDP("udp4", nil, turnSrv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	conn := newConnectedUDPConn(raw)
	defer conn.Close()
	if conn.batch == nil {
		t.Skip("ipv4 batch conn unavailable on this platform")
	}

	// Simulate pion/turn sending an initial outbound ChannelData packet on ch 0x4005.
	initPkt := make([]byte, 9)
	binary.BigEndian.PutUint16(initPkt[0:2], 0x4005)
	binary.BigEndian.PutUint16(initPkt[2:4], 5)
	copy(initPkt[4:], "hello")
	if _, err := conn.Write(initPkt); err != nil {
		t.Fatal(err)
	}
	if ch := conn.BoundChannel(); ch != 0x4005 {
		t.Fatalf("BoundChannel = 0x%x, want 0x4005", ch)
	}

	// Read initial packet on server side to learn client address.
	buf := make([]byte, 64)
	_ = turnSrv.SetReadDeadline(time.Now().Add(time.Second))
	n, cliAddr, err := turnSrv.ReadFromUDP(buf)
	if err != nil || n != 9 {
		t.Fatalf("server initial read: n=%d err=%v", n, err)
	}

	// Exercise WriteChannelData headroom batching.
	conn.StartWriteBatch()
	wire := append(make([]byte, 4), []byte("fast-tx")...)
	if err := conn.WriteChannelData(wire, 0x4005); err != nil {
		t.Fatalf("WriteChannelData: %v", err)
	}
	if err := conn.FlushWriteBatch(); err != nil {
		t.Fatalf("FlushWriteBatch: %v", err)
	}
	n, _, err = turnSrv.ReadFromUDP(buf)
	if err != nil || !bytes.Equal(buf[4:n], []byte("fast-tx")) {
		t.Fatalf("server fast TX read = %q err=%v", buf[:n], err)
	}

	// Exercise FastRX bypass vs STUN fallback.
	fastGot := make(chan string, 1)
	conn.SetFastRXHandler(func(payload []byte) {
		fastGot <- string(payload)
	})
	rxChan := make([]byte, 12)
	binary.BigEndian.PutUint16(rxChan[0:2], 0x4005)
	binary.BigEndian.PutUint16(rxChan[2:4], 8)
	copy(rxChan[4:], "fast-rx!")
	if _, err := turnSrv.WriteToUDP(rxChan, cliAddr); err != nil {
		t.Fatal(err)
	}
	stunMock := []byte{0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}
	if _, err := turnSrv.WriteToUDP(stunMock, cliAddr); err != nil {
		t.Fatal(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = conn.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], stunMock) {
		t.Fatalf("expected STUN packet on ReadFrom, got n=%d err=%v", n, err)
	}
	select {
	case got := <-fastGot:
		if got != "fast-rx!" {
			t.Fatalf("fastRX payload = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("fastRX was not invoked")
	}
}
