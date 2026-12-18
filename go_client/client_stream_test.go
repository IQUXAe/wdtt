package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"cake-net/proto"
)

func TestClientStreamManagerTCPFlowControlAndOOO(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var winUpdates []uint32
	var mgr *clientStreamManager
	mgr = newClientStreamManager(ctx, "1.1.1.1", func(ft uint8, flowID uint32, payload []byte) bool {
		switch ft {
		case proto.FrameL4Open:
			var win [4]byte
			binary.BigEndian.PutUint32(win[:], 4096)
			go mgr.handleFrame(proto.FrameL4Window, flowID, win[:])
		case proto.FrameL4Data:
			// Echo incoming client payload with chunk 1 delivered before chunk 0.
			data := append([]byte(nil), payload[4:]...)
			half := len(data) / 2
			go func() {
				p1 := make([]byte, 4+len(data[half:]))
				binary.BigEndian.PutUint32(p1[0:4], 1)
				copy(p1[4:], data[half:])
				mgr.handleFrame(proto.FrameL4Data, flowID, p1)

				p0 := make([]byte, 4+len(data[:half]))
				binary.BigEndian.PutUint32(p0[0:4], 0)
				copy(p0[4:], data[:half])
				mgr.handleFrame(proto.FrameL4Data, flowID, p0)

				mgr.handleFrame(proto.FrameL4Close, flowID, []byte{0})
			}()
		case proto.FrameL4Window:
			if len(payload) == 4 {
				mu.Lock()
				winUpdates = append(winUpdates, binary.BigEndian.Uint32(payload))
				mu.Unlock()
			}
		}
		return true
	})
	defer mgr.Close()

	conn, err := mgr.DialContext(ctx, "tcp4", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	want := []byte("cake-l4-stream-ordered-payload")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stream data = %q, want %q", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(winUpdates) == 0 {
		t.Fatal("expected L4 window credit updates on Read")
	}
}

func TestClientStreamManagerUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mgr *clientStreamManager
	mgr = newClientStreamManager(ctx, "1.1.1.1", func(ft uint8, flowID uint32, payload []byte) bool {
		if ft == proto.FrameL4UDP {
			_, target, dgram, err := proto.DecodeL4Open(payload)
			if err != nil || target != netip.MustParseAddrPort("8.8.8.8:53") {
				return false
			}
			replyHdr := proto.EncodeL4Open(nil, 17, target)
			resp := append(replyHdr, bytes.ToUpper(dgram)...)
			go mgr.handleFrame(proto.FrameL4UDP, flowID, resp)
			return true
		}
		return false
	})
	defer mgr.Close()

	u, err := mgr.DialContext(ctx, "udp4", "8.8.8.8:53")
	if err != nil {
		t.Fatalf("DialContext UDP: %v", err)
	}
	defer u.Close()
	if _, err := u.Write([]byte("dns-query")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = u.SetReadDeadline(time.Now().Add(time.Second))
	n, err := u.Read(buf)
	if err != nil || string(buf[:n]) != "DNS-QUERY" {
		t.Fatalf("UDP read = %q, %v", buf[:n], err)
	}
}
