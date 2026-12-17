package main

import (
	"net"
	"testing"
	"time"

	"wdtt.local/proto"
)

func TestDeviceWGRelayKeepsStableSourceAndChunksRepliesAcrossPaths(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	relay, first, err := acquireDeviceWGRelay("test-session-012345", listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(first)
	_, second, err := acquireDeviceWGRelay("test-session-012345", listener.LocalAddr().String(), proto.Worker{Slot: 2, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(second)

	read := func() *net.UDPAddr {
		t.Helper()
		buf := make([]byte, 64)
		if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		_, addr, err := listener.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		return addr
	}
	if err := relay.writeFrom(first, []byte("first")); err != nil {
		t.Fatal(err)
	}
	firstSource := read()
	if err := relay.writeFrom(second, []byte("second")); err != nil {
		t.Fatal(err)
	}
	secondSource := read()
	if firstSource.Port != secondSource.Port {
		t.Fatalf("shared relay changed WireGuard source port: %d -> %d", firstSource.Port, secondSource.Port)
	}
	if _, err := listener.WriteToUDP([]byte("reply"), secondSource); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-first.downstream:
		if string(got) != "reply" {
			t.Fatalf("unexpected reply %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("first scheduled path did not receive WireGuard reply")
	}
}

func TestDeviceWGRelayRetiresOlderSlotAttemptAndRejectsStale(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	const sessionID = "test-slot-retire-0123"
	relay, att1, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Lower attempt for same slot must be rejected.
	if _, _, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 1}, nil); err == nil {
		t.Fatal("accepted stale lower attempt")
	}
	// Duplicate active attempt for same slot must be rejected.
	if _, _, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 2}, nil); err == nil {
		t.Fatal("accepted duplicate active attempt")
	}

	// Higher attempt retires previous attachment for the same slot.
	relay2, att3, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 3}, nil)
	if err != nil {
		t.Fatalf("acquire attempt 3: %v", err)
	}
	defer relay2.release(att3)
	if !att1.isRetired() {
		t.Fatal("older slot attachment was not retired")
	}
	if err := relay.writeFrom(att1, []byte("stale")); err == nil {
		t.Fatal("retired attachment was allowed to write")
	}
}

func TestDeviceWGRelaySpillsOverWhenPrimaryAttachmentQueueIsFull(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	const sessionID = "test-spillover-01234"
	relay, first, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(first)
	_, second, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 2, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(second)

	// Fill first attachment's downstream channel completely so primary offer fails.
	for len(first.downstream) < cap(first.downstream) {
		first.downstream <- make([]byte, 64)
	}

	relay.dispatchPacket([]byte("spilled-packet"))

	select {
	case got := <-second.downstream:
		if string(got) != "spilled-packet" {
			t.Fatalf("unexpected spilled packet %q", got)
		}
		proto.PutPacketBuf(got)
	case <-time.After(time.Second):
		t.Fatal("packet was dropped instead of spilling over to second attachment")
	}
}

func TestDeviceWGRelaySpillsOverAtSoftQueueLimitBeforeBufferbloat(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	const sessionID = "test-softlimit-01234"
	relay, first, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(first)
	_, second, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 2, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(second)

	for i := 0; i < wgRelaySoftQueueLimit; i++ {
		first.downstream <- make([]byte, 64)
	}

	relay.dispatchPacket([]byte("avoid-bloat"))

	select {
	case got := <-second.downstream:
		if string(got) != "avoid-bloat" {
			t.Fatalf("unexpected packet %q", got)
		}
		proto.PutPacketBuf(got)
	case <-time.After(time.Second):
		t.Fatal("packet queued into congested path instead of spilling over at soft limit")
	}
}

func TestDeviceWGRelayPrioritizesFastUDPAttachments(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	const sessionID = "test-tier-rtt-01234"
	relay, slowTCP, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 1, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(slowTCP)
	_, slowUDP, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 2, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(slowUDP)
	_, fastUDP, err := acquireDeviceWGRelay(sessionID, listener.LocalAddr().String(), proto.Worker{Slot: 3, Attempt: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(fastUDP)

	slowTCP.tier.Store(uint32(proto.PathTierStream))
	slowTCP.rttNs.Store(int64(25 * time.Millisecond))
	slowUDP.tier.Store(uint32(proto.PathTierUDP))
	slowUDP.rttNs.Store(int64(80 * time.Millisecond))
	fastUDP.tier.Store(uint32(proto.PathTierUDP))
	fastUDP.rttNs.Store(int64(20 * time.Millisecond))

	for i := 0; i < 8; i++ {
		relay.dispatchPacket([]byte("fast-only"))
	}
	if len(slowTCP.downstream) != 0 || len(slowUDP.downstream) != 0 || len(fastUDP.downstream) != 8 {
		t.Fatalf("tcp=%d slowUDP=%d fastUDP=%d, want 0/0/8", len(slowTCP.downstream), len(slowUDP.downstream), len(fastUDP.downstream))
	}
	for len(fastUDP.downstream) > 0 {
		proto.PutPacketBuf(<-fastUDP.downstream)
	}
}
