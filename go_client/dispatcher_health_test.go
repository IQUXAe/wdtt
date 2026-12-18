package main

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"cake-net/proto"
)

func cakeTestIPv4Packet(protoNum byte, srcPort, dstPort uint16, tcpFlags byte, payloadLen int) []byte {
	pkt := make([]byte, 20+20+payloadLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[9] = protoNum
	copy(pkt[12:16], []byte{10, 66, 66, 2})
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	if protoNum == 6 {
		pkt[33] = tcpFlags
	}
	return pkt
}

func TestUserTrafficDetectionRequiresValidIPPacket(t *testing.T) {
	if isUserTrafficIPPacket([]byte{1, 2, 3}) {
		t.Fatal("short slice must not count as user IP traffic")
	}
	if !isUserTrafficIPPacket(cakeTestIPv4Packet(6, 50000, 443, 0x10, 20)) {
		t.Fatal("IPv4 packet must count as user traffic")
	}
}

func TestUnansweredTrafficUsesFirstSendDespiteContinuousRetries(t *testing.T) {
	d := &Dispatcher{}
	startedAt := time.Unix(100, 0)

	d.noteUserTrafficSent(startedAt)
	d.noteUserTrafficSent(startedAt.Add(40 * time.Second))

	if stalledFor, stalled := d.claimStalledUserTraffic(startedAt.Add(46*time.Second), 45*time.Second); !stalled || stalledFor != 46*time.Second {
		t.Fatal("continuous outgoing traffic must not postpone stall detection")
	}
	if _, stalled := d.claimStalledUserTraffic(startedAt.Add(47*time.Second), 45*time.Second); stalled {
		t.Fatal("a reported stall must be claimed only once")
	}
}

func TestUserResponseClearsUnansweredTraffic(t *testing.T) {
	d := &Dispatcher{}
	startedAt := time.Unix(100, 0)

	d.noteUserTrafficSent(startedAt)
	if d.noteUserTrafficResponse() {
		t.Fatal("an ordinary response must not report recovery without a prior stall")
	}
	if _, stalled := d.claimStalledUserTraffic(startedAt.Add(time.Minute), 45*time.Second); stalled {
		t.Fatal("a real user response must clear the unanswered traffic timer")
	}
}

func TestFirstResponseAfterReportedStallReportsRecoveryOnce(t *testing.T) {
	d := &Dispatcher{}
	startedAt := time.Unix(100, 0)
	d.noteUserTrafficSent(startedAt)
	if _, stalled := d.claimStalledUserTraffic(startedAt.Add(time.Minute), 45*time.Second); !stalled {
		t.Fatal("expected a reported stall")
	}
	if !d.noteUserTrafficResponse() {
		t.Fatal("the first response after a stall must report recovery")
	}
	if d.noteUserTrafficResponse() {
		t.Fatal("recovery must be reported only once")
	}
}

func TestDeviceStateChangeClearsPendingAndReportedTrafficStall(t *testing.T) {
	d := &Dispatcher{}
	startedAt := time.Unix(100, 0)
	d.noteUserTrafficSent(startedAt)
	if _, stalled := d.claimStalledUserTraffic(startedAt.Add(time.Minute), 45*time.Second); !stalled {
		t.Fatal("expected a reported stall before the device state change")
	}
	d.resetUserTrafficHealth()
	if _, stalled := d.claimStalledUserTraffic(startedAt.Add(2*time.Minute), 45*time.Second); stalled {
		t.Fatal("sleep or wake must clear the old unanswered traffic timer")
	}
	if d.noteUserTrafficResponse() {
		t.Fatal("a response after reset must not report recovery from an obsolete stall")
	}
}

func TestProxyModeDoesNotTreatSilentFlowAsGlobalTransportFailure(t *testing.T) {
	d := &Dispatcher{}
	startedAt := time.Unix(100, 0)

	d.setUnansweredUserTrafficHealthEnabled(false)
	d.noteUserTrafficSent(startedAt)
	if _, stalled := d.claimStalledUserTraffic(startedAt.Add(10*time.Minute), 45*time.Second); stalled {
		t.Fatal("a silent proxy flow must not fail the shared transport")
	}
	if d.noteUserTrafficResponse() {
		t.Fatal("proxy traffic must not report recovery from a disabled watchdog")
	}
}

func TestDeviceSleepSuppressesHealthAndWakeNotifiesWorkers(t *testing.T) {
	d := &Dispatcher{}
	wakeCh := make(chan uint64, 1)
	sleepCh := make(chan struct{}, 1)
	workers := []*WorkerSlot{{ID: 1, WakeCh: wakeCh, SleepCh: sleepCh}}
	d.workers.Store(&workers)
	wakeAt := time.Unix(500, 0)

	d.noteDeviceSleep()
	select {
	case <-sleepCh:
	default:
		t.Fatal("sleep must notify workers")
	}
	if !d.shouldSuppressTransportHealth(wakeAt.Add(24 * time.Hour)) {
		t.Fatal("transport timeouts must stay suppressed while sleeping")
	}
	if generation := d.noteDeviceWake(wakeAt); generation != 1 {
		t.Fatalf("first wake generation = %d, want 1", generation)
	}
	select {
	case generation := <-wakeCh:
		if generation != 1 {
			t.Fatalf("worker wake generation = %d, want 1", generation)
		}
	default:
		t.Fatal("wake must request probe from every worker")
	}
	if !d.shouldSuppressTransportHealth(wakeAt.Add(deviceWakeHealthGrace - time.Nanosecond)) {
		t.Fatal("transport timeouts must stay suppressed during wake grace")
	}
	if d.shouldSuppressTransportHealth(wakeAt.Add(deviceWakeHealthGrace)) {
		t.Fatal("transport health checks must resume after wake grace")
	}
}

func TestWakeGenerationRoutesOnlyThroughVerifiedWorkers(t *testing.T) {
	d := &Dispatcher{}
	workers := []*WorkerSlot{
		{ID: 1, WakeCh: make(chan uint64, 1), WakeAckCh: make(chan uint64, 1)},
		{ID: 2, WakeCh: make(chan uint64, 1), WakeAckCh: make(chan uint64, 1)},
	}
	d.workers.Store(&workers)

	generation := d.noteDeviceWake(time.Unix(700, 0))
	if workerEligibleForWakeGeneration(workers[0], generation, false) ||
		workerEligibleForWakeGeneration(workers[1], generation, false) {
		t.Fatal("workers must wait until own wake response")
	}
	d.acknowledgeWorkerWake(workers[0], generation)
	if !workerEligibleForWakeGeneration(workers[0], generation, false) ||
		workerEligibleForWakeGeneration(workers[1], generation, false) {
		t.Fatal("wake acknowledgement isolation broken")
	}
}

func TestDispatcherTUNRoundTripAndFlowPinning(t *testing.T) {
	tunConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	appPeer, err := net.DialUDP("udp4", nil, tunConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer appPeer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disp := NewDispatcher(ctx, &relayPacketTUNAdapter{conn: tunConn}, NewStats(), "1.1.1.1", "10.66.66.2/32", 1360)
	defer disp.Shutdown()

	slow := &WorkerSlot{ID: 1, pathKind: "udp", SendCh: make(chan outboundFrame, 128)}
	fast := &WorkerSlot{ID: 2, pathKind: "udp", SendCh: make(chan outboundFrame, 128)}
	slow.LastRTTNs.Store(int64(250 * time.Millisecond))
	fast.LastRTTNs.Store(int64(20 * time.Millisecond))
	disp.Register(slow)
	disp.Register(fast)

	for i := 0; i < 8; i++ {
		pkt := cakeTestIPv4Packet(6, 51000, 443, 0x10, 40)
		pkt[40] = byte(i)
		if _, err := appPeer.Write(pkt); err != nil {
			t.Fatal(err)
		}
	}

	deadline := time.After(2 * time.Second)
	for count := 0; count < 8; count++ {
		select {
		case f := <-fast.SendCh:
			if f.frameType != proto.FrameL3IP {
				t.Fatalf("unexpected frameType %d", f.frameType)
			}
			proto.PutPacketBuf(f.poolBuf)
		case <-deadline:
			t.Fatalf("timed out waiting for pinned fast packets (%d/8)", count)
		}
	}
	if len(slow.SendCh) != 0 {
		t.Fatalf("slow worker unexpectedly received %d bulk packets", len(slow.SendCh))
	}

	down := proto.GetPacketBuf(64)
	copy(down, cakeTestIPv4Packet(6, 443, 51000, 0x10, 24))
	disp.ReturnCh <- down

	buf := make([]byte, 256)
	_ = appPeer.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := appPeer.Read(buf); err != nil || n != 64 {
		t.Fatalf("appPeer Read = (%d, %v)", n, err)
	}
}

func TestDispatcherDuplicatesSmallCriticalPacket(t *testing.T) {
	d := NewDispatcher(context.Background(), nil, NewStats(), "1.1.1.1", "10.66.66.2/32", 1360)
	defer d.Shutdown()

	w1 := &WorkerSlot{ID: 1, pathKind: "udp", SendCh: make(chan outboundFrame, 16)}
	w2 := &WorkerSlot{ID: 2, pathKind: "udp", SendCh: make(chan outboundFrame, 16)}
	w1.LastRTTNs.Store(int64(20 * time.Millisecond))
	w2.LastRTTNs.Store(int64(24 * time.Millisecond))
	d.Register(w1)
	d.Register(w2)

	syn := proto.GetPacketBuf(44)
	copy(syn, cakeTestIPv4Packet(6, 52000, 443, 0x02, 4))
	d.dispatchPacket(syn)

	total := len(w1.SendCh) + len(w2.SendCh)
	if len(w1.SendCh) != 1 || len(w2.SendCh) != 1 || total != 2 {
		t.Fatalf("expected critical SYN duplicated across both fast workers, w1=%d w2=%d", len(w1.SendCh), len(w2.SendCh))
	}
}
