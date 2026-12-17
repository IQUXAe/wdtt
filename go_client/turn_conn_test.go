package main

import (
	"bytes"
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
