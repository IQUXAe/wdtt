package main

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"wdtt.local/proto"
)

const (
	wireGuardTransportDataType = 4
	wireGuardEmptyDataSize     = 32

	returnChBuf           = 1024
	localRelayBatchSize   = 32
	workerSoftQueueLimit  = 64
	deviceWakeHealthGrace = 60 * time.Second
)

func isWireGuardUserDataPacket(packet []byte) bool {
	return len(packet) > wireGuardEmptyDataSize &&
		binary.LittleEndian.Uint32(packet[:4]) == wireGuardTransportDataType
}

type WorkerSlot struct {
	// Immutable transport family of this authenticated worker, never an endpoint.
	pathKind  string
	queue     *proto.TransportQueue
	ID        int
	SendCh    chan []byte
	WakeCh    chan uint64
	SleepCh   chan struct{}
	WakeAckCh chan uint64
	// Old servers consume keepalives without sending pongs. Learn support from
	// an actual reply instead of inferring it from a version or transport mode.
	KeepaliveReplySeen atomic.Bool
	// A worker may stay registered while its UDP socket is stale after
	// Android Doze. User packets must not use it until the current wake probe
	// receives a response from the server, or its replacement gets a fresh config.
	WakeVerifiedGeneration atomic.Uint64
	LastRTTNs              atomic.Int64
}

func (w *WorkerSlot) queueDepth() int {
	if w.queue != nil {
		return len(w.queue.Items)
	}
	return len(w.SendCh)
}

func (w *WorkerSlot) offerData(p []byte) bool {
	if w.queue != nil {
		return w.queue.Offer(p)
	}
	select {
	case w.SendCh <- p:
		return true
	default:
		return false
	}
}

type relayPacketIO interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
}

type Dispatcher struct {
	workerAttempt                       atomic.Uint64
	dispatchMu                          sync.Mutex
	downlinkOrder                       proto.TransportOrder
	localConn                           relayPacketIO
	clientAddr                          atomic.Pointer[net.Addr]
	workers                             atomic.Pointer[[]*WorkerSlot]
	mu                                  sync.Mutex
	rrIndex                             int
	rrCount                             int
	ReturnCh                            chan []byte
	ctx                                 context.Context
	cancel                              context.CancelFunc
	wg                                  sync.WaitGroup
	stats                               *Stats
	firstUnansweredUserTxAt             atomic.Int64
	stalledUserTraffic                  atomic.Bool
	unansweredUserTrafficHealthDisabled atomic.Bool
	deviceSleeping                      atomic.Bool
	wakeGeneration                      atomic.Uint64
	wakeHealthGraceUntil                atomic.Int64
}

func NewDispatcher(ctx context.Context, localConn relayPacketIO, stats *Stats, _ ...string) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	d := &Dispatcher{
		localConn: localConn,
		ReturnCh:  make(chan []byte, returnChBuf),
		ctx:       dctx,
		cancel:    dcancel,
		stats:     stats,
	}
	empty := make([]*WorkerSlot, 0)
	d.workers.Store(&empty)

	d.wg.Add(2)
	go d.readLoop()
	go d.writeLoop()
	if proto.MetricsEnabled.Load() {
		d.wg.Add(1)
		go d.runDownlinkOrderMetrics()
	}
	return d
}

func (d *Dispatcher) runDownlinkOrderMetrics() {
	defer d.wg.Done()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
			d.downlinkOrder.Report("client_downlink")
		}
	}
}

func (d *Dispatcher) Shutdown() {
	d.cancel()
	d.wg.Wait()
	d.downlinkOrder.Report("client_downlink")
}

func (d *Dispatcher) Register(w *WorkerSlot) {
	d.mu.Lock()
	oldWorkers := d.workers.Load()
	newWorkers := make([]*WorkerSlot, len(*oldWorkers)+1)
	copy(newWorkers, *oldWorkers)
	newWorkers[len(*oldWorkers)] = w
	d.workers.Store(&newWorkers)
	d.mu.Unlock()
	log.Printf("[ДИСП] Воркер #%d зарегистрирован (всего: %d)", w.ID, len(newWorkers))

	generation := d.wakeGeneration.Load()
	if generation > 0 && !d.deviceSleeping.Load() && w.WakeCh != nil {
		offerLatestGeneration(w.WakeCh, generation)
		d.logWakeStatus(generation)
	}
}

func (d *Dispatcher) Unregister(slot *WorkerSlot) {
	d.mu.Lock()
	oldWorkers := d.workers.Load()
	newWorkers := make([]*WorkerSlot, 0, len(*oldWorkers))
	for _, w := range *oldWorkers {
		if w != slot {
			newWorkers = append(newWorkers, w)
		}
	}
	d.workers.Store(&newWorkers)
	d.mu.Unlock()
	log.Printf("[ДИСП] Воркер #%d отключён (осталось: %d)", slot.ID, len(newWorkers))
	if generation := d.wakeGeneration.Load(); generation > 0 && !d.deviceSleeping.Load() {
		d.logWakeStatus(generation)
	}
}

func localIPv4BatchConn(conn relayPacketIO) *ipv4.PacketConn {
	pc, ok := conn.(net.PacketConn)
	if !ok {
		return nil
	}
	return proto.NewIPv4BatchConn(pc)
}

func (d *Dispatcher) readLoop() {
	defer d.wg.Done()
	if batchConn := localIPv4BatchConn(d.localConn); batchConn != nil {
		d.readBatchLoop(batchConn)
		return
	}
	for d.ctx.Err() == nil {
		pkt := proto.GetPacketBuf(2048)
		n, addr, err := d.localConn.ReadFrom(pkt)
		if err != nil {
			proto.PutPacketBuf(pkt)
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		d.clientAddr.Store(&addr)
		d.stats.TotalBytesUp.Add(int64(n))
		d.dispatchPacket(pkt[:n])
	}
}

func (d *Dispatcher) readBatchLoop(batchConn *ipv4.PacketConn) {
	messages := make([]ipv4.Message, localRelayBatchSize)
	for i := range messages {
		messages[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	for d.ctx.Err() == nil {
		n, err := batchConn.ReadBatch(messages, 0)
		if n > 0 {
			d.consumeBatchMessages(messages[:n])
		}
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func (d *Dispatcher) consumeBatchMessages(messages []ipv4.Message) {
	var batchBytes int64
	var lastAddr net.Addr
	for i := range messages {
		msg := &messages[i]
		if msg.N > 0 {
			if msg.Addr != nil {
				lastAddr = msg.Addr
			}
			pkt := proto.GetPacketBuf(msg.N)
			copy(pkt, msg.Buffers[0][:msg.N])
			batchBytes += int64(msg.N)
			d.dispatchPacket(pkt)
		}
		msg.N = 0
	}
	if lastAddr != nil {
		addr := lastAddr
		d.clientAddr.Store(&addr)
	}
	if batchBytes > 0 {
		d.stats.TotalBytesUp.Add(batchBytes)
	}
}

func (d *Dispatcher) tryDispatchPass(
	pkt []byte,
	ws []*WorkerSlot,
	idx int,
	wakeGen uint64,
	sleeping bool,
	maxDepth int,
	minRTTNs int64,
	maxTier proto.PathTier,
) bool {
	nw := len(ws)
	for offset := 0; offset < nw; offset++ {
		candidateIdx := (idx + offset) % nw
		candidate := ws[candidateIdx]
		if !workerEligibleForWakeGeneration(candidate, wakeGen, sleeping) {
			continue
		}
		if proto.PathTierFromKind(candidate.pathKind) > maxTier {
			continue
		}
		if maxDepth > 0 && candidate.queueDepth() >= maxDepth {
			continue
		}
		if minRTTNs > 0 && !workerWithinFastRTT(candidate, minRTTNs) {
			continue
		}
		if candidate.offerData(pkt) {
			proto.AdvanceMultipathRR(&d.rrIndex, &d.rrCount, offset, candidateIdx, nw, proto.MultipathRelayChunk)
			return true
		}
	}
	return false
}

func (d *Dispatcher) dispatchPacket(pkt []byte) {
	d.dispatchMu.Lock()
	defer d.dispatchMu.Unlock()
	workersPtr := d.workers.Load()
	if workersPtr == nil || len(*workersPtr) == 0 {
		proto.PutPacketBuf(pkt)
		return
	}

	ws := *workersPtr
	nw := len(ws)
	wakeGen := d.wakeGeneration.Load()
	sleeping := d.deviceSleeping.Load()
	idx := d.rrIndex % nw
	minUDPRTT := minEligibleWorkerRTT(ws, wakeGen, sleeping, proto.PathTierUDP)
	minAnyRTT := minEligibleWorkerRTT(ws, wakeGen, sleeping, proto.PathTierStream)

	// Prefer fast, uncongested UDP workers first; fall back to slower/stream
	// workers only when primary UDP paths cannot absorb the burst.
	sent := d.tryDispatchPass(pkt, ws, idx, wakeGen, sleeping, workerSoftQueueLimit, minUDPRTT, proto.PathTierUDP)
	if !sent && minUDPRTT > 0 {
		sent = d.tryDispatchPass(pkt, ws, idx, wakeGen, sleeping, workerSoftQueueLimit, 0, proto.PathTierUDP)
	}
	if !sent {
		sent = d.tryDispatchPass(pkt, ws, idx, wakeGen, sleeping, workerSoftQueueLimit, minAnyRTT, proto.PathTierStream)
	}
	if !sent && minAnyRTT > 0 {
		sent = d.tryDispatchPass(pkt, ws, idx, wakeGen, sleeping, workerSoftQueueLimit, 0, proto.PathTierStream)
	}
	if !sent {
		sent = d.tryDispatchPass(pkt, ws, idx, wakeGen, sleeping, 0, 0, proto.PathTierStream)
	}
	if !sent {
		d.rrIndex = (idx + 1) % nw
		d.rrCount = 0
		proto.PutPacketBuf(pkt)
	}
}
