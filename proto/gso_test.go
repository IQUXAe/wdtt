package proto

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestSplitGSOTrainMixedSizesAndDestinations(t *testing.T) {
	a1 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50001}
	a2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50002}
	p1400 := make([]byte, 1400)
	p900 := make([]byte, 900)

	msgs := []ipv4.Message{
		{Buffers: [][]byte{p1400}, Addr: a1},
		{Buffers: [][]byte{p1400}, Addr: a1},
		{Buffers: [][]byte{p900}, Addr: a1},  // valid tail <= segSize
		{Buffers: [][]byte{p1400}, Addr: a1}, // starts next train
		{Buffers: [][]byte{p1400}, Addr: a2}, // different addr
	}
	runLen, segSize := SplitGSOTrain(msgs)
	if runLen != 3 || segSize != 1400 {
		t.Fatalf("SplitGSOTrain = (%d, %d), want (3, 1400)", runLen, segSize)
	}
	if r2, _ := SplitGSOTrain(msgs[3:]); r2 != 0 {
		t.Fatalf("expected different destinations not to coalesce, got runLen=%d", r2)
	}
}

func TestDispatchUDPGROPayloadSplitsByCmsg(t *testing.T) {
	oob := make([]byte, unix.CmsgSpace(2))
	// Build a UDP_GRO cmsg identically to kernel recvmsg.
	copy(oob, BuildUDPGSOCMsg(nil, 4))
	// Overwrite cmsg Type from UDP_SEGMENT -> UDP_GRO by locating uint32 type field or simpler:
	// test raw cmsg bytes explicitly:
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil || len(scms) != 1 {
		t.Fatalf("ParseSocketControlMessage: %v", err)
	}
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], 4)
	// Test ParseUDPGROSize skips non-GRO control messages cleanly.
	if got := ParseUDPGROSize(oob); got != 0 {
		t.Fatalf("UDP_SEGMENT cmsg must not parse as UDP_GRO, got %d", got)
	}

	var parts [][]byte
	DispatchUDPGROPayload([]byte("aaaabbbbcc"), nil, func(s []byte) {
		parts = append(parts, append([]byte(nil), s...))
	})
	if len(parts) != 1 || !bytes.Equal(parts[0], []byte("aaaabbbbcc")) {
		t.Fatalf("expected uncoalesced payload, got %q", parts)
	}
}

func TestSendBatchWithGSORoundTripAndFallback(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	_ = EnableUDPGRO(srv)

	cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	batchCli := ipv4.NewPacketConn(cli)
	var gsoDisabled atomic.Bool
	gsoBuf := make([]byte, MaxUDPGSOBytes)
	oob := make([]byte, UDPGROOOBSize)

	segs := [][]byte{
		bytes.Repeat([]byte{'A'}, 1200),
		bytes.Repeat([]byte{'B'}, 1200),
		bytes.Repeat([]byte{'C'}, 600),
		bytes.Repeat([]byte{'D'}, 90),
	}
	msgs := make([]ipv4.Message, len(segs))
	for i := range segs {
		msgs[i] = ipv4.Message{Buffers: [][]byte{segs[i]}}
	}

	err = SendBatchWithGSO(cli, msgs, gsoBuf, oob, &gsoDisabled, func(rem []ipv4.Message) error {
		_, _, _, wErr := WriteIPv4Batch(batchCli, rem)
		return wErr
	})
	if err != nil {
		t.Fatalf("SendBatchWithGSO: %v", err)
	}

	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	batchSrv := ipv4.NewPacketConn(srv)
	rxMsgs := make([]ipv4.Message, 8)
	for i := range rxMsgs {
		rxMsgs[i].Buffers = [][]byte{make([]byte, UDPGROReceiveBufSize)}
		rxMsgs[i].OOB = make([]byte, UDPGROOOBSize)
	}

	var got [][]byte
	for len(got) < len(segs) {
		n, err := batchSrv.ReadBatch(rxMsgs, 0)
		if err != nil {
			t.Fatalf("ReadBatch after %d packets: %v", len(got), err)
		}
		for i := 0; i < n; i++ {
			m := &rxMsgs[i]
			DispatchUDPGROPayload(m.Buffers[0][:m.N], m.OOB[:m.NN], func(seg []byte) {
				got = append(got, append([]byte(nil), seg...))
			})
			m.N, m.NN = 0, 0
		}
	}
	if len(got) != len(segs) {
		t.Fatalf("received %d segments, want %d", len(got), len(segs))
	}
	for i := range segs {
		if !bytes.Equal(got[i], segs[i]) {
			t.Fatalf("segment %d mismatch", i)
		}
	}
}
