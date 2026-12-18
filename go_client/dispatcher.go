package main

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
)

const (
	returnChBuf           = 1024
	localRelayBatchSize   = 32
	workerSoftQueueLimit  = 64
	deviceWakeHealthGrace = 60 * time.Second
)

type outboundFrame struct {
	frameType uint8
	flowID    uint32
	payload   []byte
	poolBuf   []byte
}

// WorkerSlot tracks per-worker transport state, multipath scoring metrics, and send queue.
type WorkerSlot struct {
	pathKind               string
	queue                  *proto.TransportQueue
	ID                     int
	SendCh                 chan outboundFrame
	WakeCh                 chan uint64
	SleepCh                chan struct{}
	WakeAckCh              chan uint64
	KeepaliveReplySeen     atomic.Bool
	WakeVerifiedGeneration atomic.Uint64
	LastRTTNs              atomic.Int64
	ServerLossPm           atomic.Uint32
	Loss                   proto.LossTracker
}

func (w *WorkerSlot) queueDepth() int {
	if w.queue != nil {
		return len(w.queue.Items)
	}
	return len(w.SendCh)
}

func (w *WorkerSlot) lossPermille() uint16 {
	localLoss, _ := w.Loss.Snapshot()
	srvLoss := uint16(w.ServerLossPm.Load())
	return max(localLoss, srvLoss)
}

func (w *WorkerSlot) deliveryBps() uint32 {
	_, bps := w.Loss.Snapshot()
	return bps
}

func (w *WorkerSlot) offerFrame(frame outboundFrame) bool {
	if w.SendCh == nil {
		return false
	}
	select {
	case w.SendCh <- frame:
		return true
	default:
		return false
	}
}

// isUserTrafficIPPacket checks whether a raw IP packet represents user traffic.
func isUserTrafficIPPacket(packet []byte) bool {
	if len(packet) < 20 {
		return false
	}
	v := packet[0] >> 4
	return v == 4 || v == 6
}

type Dispatcher struct {
	workerAttempt                       atomic.Uint64
	dispatchMu                          sync.Mutex
	downlinkOrder                       proto.TransportOrder
	tunMu                               sync.Mutex
	tun                                 packetTUNIO
	tunAttached                         atomic.Bool
	workers                             atomic.Pointer[[]*WorkerSlot]
	flowPins                            *proto.FlowPinTable
	gvisorFlows                         map[uint32]int64
	gvisor                              *gVisorEndpoint
	streams                             *clientStreamManager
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

func NewDispatcher(
	ctx context.Context,
	tun packetTUNIO,
	stats *Stats,
	dnsServer string,
	localAddr string,
	mtu int,
) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	d := &Dispatcher{
		flowPins:    proto.NewFlowPinTable(),
		gvisorFlows: make(map[uint32]int64),
		ReturnCh:    make(chan []byte, returnChBuf),
		ctx:         dctx,
		cancel:      dcancel,
		stats:       stats,
	}
	empty := make([]*WorkerSlot, 0)
	d.workers.Store(&empty)
	d.streams = newClientStreamManager(dctx, dnsServer, d.sendStreamFrame)

	if tun != nil {
		d.attachRuntimeTUN(tun, localAddr, dnsServer, mtu)
	}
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
	if d.streams != nil {
		d.streams.Close()
	}
	if d.gvisor != nil {
		d.gvisor.Close()
	}
	d.tunMu.Lock()
	tun := d.tun
	d.tunMu.Unlock()
	if tun != nil {
		_ = tun.Close()
	}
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
	log.Printf("[ДИСП] Воркер #%d зарегистрирован (%s, всего: %d)", w.ID, w.pathKind, len(newWorkers))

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

func (d *Dispatcher) buildCandidatesLocked(ws []*WorkerSlot, wakeGen uint64, sleeping bool) ([]int, []proto.WorkerMetrics) {
	indices := make([]int, 0, len(ws))
	cands := make([]proto.WorkerMetrics, 0, len(ws))
	for i, w := range ws {
		if !workerEligibleForWakeGeneration(w, wakeGen, sleeping) {
			continue
		}
		indices = append(indices, i)
		cands = append(cands, proto.WorkerMetrics{
			Slot:         uint16(w.ID),
			Tier:         proto.PathTierFromKind(w.pathKind),
			LossPermille: w.lossPermille(),
			DeliveryBps:  w.deliveryBps(),
			RTTNs:        w.LastRTTNs.Load(),
			QueueDepth:   w.queueDepth(),
			SoftLimit:    workerSoftQueueLimit,
		})
	}
	return indices, cands
}

func hasFastDatagramCandidate(cands []proto.WorkerMetrics) bool {
	for _, c := range cands {
		if c.Tier < proto.PathTierStream {
			return true
		}
	}
	return false
}

func isIPv4TCPSYN(pkt []byte) bool {
	if len(pkt) < 34 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+14 {
		return false
	}
	return pkt[ihl+13]&0x02 != 0
}

func (d *Dispatcher) sendStreamFrame(frameType uint8, flowID uint32, payload []byte) bool {
	d.dispatchMu.Lock()
	defer d.dispatchMu.Unlock()
	workersPtr := d.workers.Load()
	if workersPtr == nil || len(*workersPtr) == 0 {
		return false
	}
	ws := *workersPtr
	indices, cands := d.buildCandidatesLocked(ws, d.wakeGeneration.Load(), d.deviceSleeping.Load())
	if len(cands) == 0 {
		return false
	}
	primary, _ := proto.SelectPinnedWorker(flowID, cands, d.flowPins, time.Now().UnixNano())
	if primary < 0 {
		return false
	}
	cp := proto.GetPacketBuf(len(payload))
	copy(cp, payload)
	return ws[indices[primary]].offerFrame(outboundFrame{
		frameType: frameType,
		flowID:    flowID,
		payload:   cp,
		poolBuf:   cp,
	})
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
	indices, cands := d.buildCandidatesLocked(ws, d.wakeGeneration.Load(), d.deviceSleeping.Load())
	if len(cands) == 0 {
		proto.PutPacketBuf(pkt)
		return
	}
	nowNs := time.Now().UnixNano()
	flowID := proto.ComputeFlowID(pkt)
	if d.shouldRouteViaGVisorLocked(pkt, flowID, cands, nowNs) {
		d.gvisor.InjectIPPacket(pkt)
		proto.PutPacketBuf(pkt)
		return
	}
	primary, backup := proto.SelectPinnedWorker(flowID, cands, d.flowPins, nowNs)
	if primary < 0 {
		proto.PutPacketBuf(pkt)
		return
	}
	d.dispatchL3Pinned(ws, indices, primary, backup, flowID, pkt)
}

func (d *Dispatcher) shouldRouteViaGVisorLocked(pkt []byte, flowID uint32, cands []proto.WorkerMetrics, nowNs int64) bool {
	if d.gvisor == nil || len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return false
	}
	if d.gvisorFlows == nil {
		d.gvisorFlows = make(map[uint32]int64)
	}
	if _, active := d.gvisorFlows[flowID]; active {
		d.gvisorFlows[flowID] = nowNs
		return true
	}
	if !hasFastDatagramCandidate(cands) && isIPv4TCPSYN(pkt) {
		if len(d.gvisorFlows) > 512 {
			cutoff := nowNs - int64(5*time.Minute)
			for k, ts := range d.gvisorFlows {
				if ts < cutoff {
					delete(d.gvisorFlows, k)
				}
			}
		}
		d.gvisorFlows[flowID] = nowNs
		return true
	}
	return false
}

func (d *Dispatcher) dispatchL3Pinned(ws []*WorkerSlot, indices []int, primary, backup int, flowID uint32, pkt []byte) {
	if backup >= 0 && backup != primary && proto.IsSmallCriticalPacket(pkt) {
		dup := proto.GetPacketBuf(len(pkt))
		copy(dup, pkt)
		if !ws[indices[backup]].offerFrame(outboundFrame{
			frameType: proto.FrameL3IP,
			flowID:    flowID,
			payload:   dup,
			poolBuf:   dup,
		}) {
			proto.PutPacketBuf(dup)
		}
	}
	if !ws[indices[primary]].offerFrame(outboundFrame{
		frameType: proto.FrameL3IP,
		flowID:    flowID,
		payload:   pkt,
		poolBuf:   pkt,
	}) {
		proto.PutPacketBuf(pkt)
	}
}
