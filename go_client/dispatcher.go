package main

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"wdtt.local/proto"
)

const (
	wireGuardTransportDataType = 4
	wireGuardEmptyDataSize     = 32
)

func isWireGuardUserDataPacket(packet []byte) bool {
	return len(packet) > wireGuardEmptyDataSize &&
		binary.LittleEndian.Uint32(packet[:4]) == wireGuardTransportDataType
}

var pktPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 2048)
	},
}

func getPktBuf(size int) []byte {
	b := pktPool.Get().([]byte)
	if cap(b) < size {
		b = make([]byte, size)
	}
	return b[:size]
}

func putPktBuf(b []byte) {
	if cap(b) < 2048 {
		return
	}
	pktPool.Put(b[:cap(b)])
}

const (
	returnChBuf           = 1024
	localRelayBatchSize   = 32
	deviceWakeHealthGrace = 60 * time.Second

	// chunkSize — количество последовательных пакетов, отправляемых в один worker
	// перед переключением на следующий.
	//
	// Зачем: при round-robin (chunk=1) каждый пакет летит через разный TURN relay
	// с разным latency, что приводит к reorder на сервере. TCP внутри WireGuard
	// интерпретирует reorder как потери → cwnd collapse → скорость single-flow
	// падает до ~8 KB/s.
	//
	// С chunk=64 пакеты реже перескакивают между путями с разной задержкой. Это
	// уменьшает reorder на активной многоканальной сессии, сохраняя равномерную
	// загрузку всех workers.
	// Chunk не гарантирует порядок доставки: очереди и задержки путей различаются.
	// Replay window отбрасывает старые повторы, но не восстанавливает порядок TCP.
	//
	// Все workers по-прежнему получают одинаковую долю трафика за полный цикл;
	// фактический выигрыш зависит от различия задержек между TURN-путями.
	chunkSize = 64
)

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
	workerAttempt  atomic.Uint64
	dispatchMu     sync.Mutex
	downlinkOrder  proto.TransportOrder
	localConn      relayPacketIO
	clientAddr     atomic.Pointer[net.Addr]
	workers        atomic.Pointer[[]*WorkerSlot]
	mu             sync.Mutex // Используется только для записи
	rrIndex        int
	rrCount        int
	ReturnCh       chan []byte
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	stats          *Stats
	// firstUnansweredUserTxAt is global for the dispatcher because a reply may
	// return through a different worker than the one that sent the request.
	// Keeping the first (rather than latest) unanswered send also prevents a
	// continuous stream of retries from postponing stall detection forever.
	firstUnansweredUserTxAt atomic.Int64
	stalledUserTraffic      atomic.Bool
	// SOCKS5 forwards independent opt-in flows. A single silent destination is
	// not evidence that the shared transport failed, so that mode relies on the
	// keepalive watchdog instead of the VPN-wide unanswered-traffic watchdog.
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
		go func() {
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
		}()
	}
	return d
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

	// A replacement worker created during wake recovery must prove its new
	// socket before the dispatcher starts sending user traffic through it.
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

func (d *Dispatcher) needsUserTrafficTimestamp() bool {
	return !d.unansweredUserTrafficHealthDisabled.Load() && d.firstUnansweredUserTxAt.Load() == 0
}

func (d *Dispatcher) noteUserTrafficSent(now time.Time) {
	if d.unansweredUserTrafficHealthDisabled.Load() {
		return
	}
	d.firstUnansweredUserTxAt.CompareAndSwap(0, now.UnixNano())
}

func (d *Dispatcher) noteUserTrafficResponse() bool {
	if d.unansweredUserTrafficHealthDisabled.Load() {
		d.resetUserTrafficHealth()
		return false
	}
	d.firstUnansweredUserTxAt.Store(0)
	return d.stalledUserTraffic.Swap(false)
}

func (d *Dispatcher) setUnansweredUserTrafficHealthEnabled(enabled bool) {
	d.unansweredUserTrafficHealthDisabled.Store(!enabled)
	d.resetUserTrafficHealth()
}

func (d *Dispatcher) resetUserTrafficHealth() {
	d.firstUnansweredUserTxAt.Store(0)
	d.stalledUserTraffic.Store(false)
}

func (d *Dispatcher) noteDeviceSleep() {
	d.deviceSleeping.Store(true)
	d.wakeHealthGraceUntil.Store(0)
	d.resetUserTrafficHealth()

	workers := d.workers.Load()
	if workers == nil {
		return
	}
	for _, worker := range *workers {
		if worker.SleepCh == nil {
			continue
		}
		select {
		case worker.SleepCh <- struct{}{}:
		default:
		}
	}
}

func (d *Dispatcher) noteDeviceWake(now time.Time) uint64 {
	d.resetUserTrafficHealth()
	d.wakeHealthGraceUntil.Store(now.Add(deviceWakeHealthGrace).UnixNano())
	generation := d.wakeGeneration.Add(1)
	d.deviceSleeping.Store(false)

	workers := d.workers.Load()
	if workers == nil {
		d.logWakeStatus(generation)
		return generation
	}
	d.logWakeStatus(generation)
	for _, worker := range *workers {
		if worker.WakeCh == nil {
			continue
		}
		offerLatestGeneration(worker.WakeCh, generation)
	}
	return generation
}

func workerEligibleForWakeGeneration(worker *WorkerSlot, generation uint64, deviceSleeping bool) bool {
	if worker == nil {
		return false
	}
	return generation == 0 || deviceSleeping || worker.WakeVerifiedGeneration.Load() >= generation
}

func (d *Dispatcher) wakeStatus(generation uint64) (ready int, total int) {
	workers := d.workers.Load()
	if workers == nil {
		return 0, 0
	}
	for _, worker := range *workers {
		if worker == nil {
			continue
		}
		total++
		if worker.WakeVerifiedGeneration.Load() >= generation {
			ready++
		}
	}
	return ready, total
}

func (d *Dispatcher) logWakeStatus(generation uint64) {
	if generation == 0 || generation != d.wakeGeneration.Load() || d.deviceSleeping.Load() {
		return
	}
	ready, total := d.wakeStatus(generation)
	log.Printf("[WAKE_STATUS] generation=%d ready=%d total=%d", generation, ready, total)
}

func (d *Dispatcher) acknowledgeWorkerWake(worker *WorkerSlot, generation uint64) {
	if worker == nil || generation == 0 || generation != d.wakeGeneration.Load() || d.deviceSleeping.Load() {
		return
	}
	previous := worker.WakeVerifiedGeneration.Swap(generation)
	offerLatestGeneration(worker.WakeAckCh, generation)
	if previous < generation {
		d.logWakeStatus(generation)
	}
}

func offerLatestGeneration(ch chan uint64, generation uint64) {
	if ch == nil {
		return
	}
	select {
	case ch <- generation:
		return
	default:
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- generation:
	default:
	}
}

func (d *Dispatcher) shouldSuppressTransportHealth(now time.Time) bool {
	if d.deviceSleeping.Load() {
		return true
	}
	graceUntil := d.wakeHealthGraceUntil.Load()
	return graceUntil > 0 && now.UnixNano() < graceUntil
}

func (d *Dispatcher) claimStalledUserTraffic(now time.Time, timeout time.Duration) (time.Duration, bool) {
	if d.unansweredUserTrafficHealthDisabled.Load() {
		return 0, false
	}
	startedAt := d.firstUnansweredUserTxAt.Load()
	if startedAt == 0 {
		return 0, false
	}
	stalledFor := now.Sub(time.Unix(0, startedAt))
	if stalledFor <= timeout || !d.firstUnansweredUserTxAt.CompareAndSwap(startedAt, 0) {
		return 0, false
	}
	d.stalledUserTraffic.Store(true)
	return stalledFor, true
}

func localIPv4BatchConn(conn relayPacketIO) *ipv4.PacketConn {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return nil
	}
	uc, ok := conn.(*net.UDPConn)
	if !ok || uc == nil {
		return nil
	}
	la, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok || la.IP == nil || la.IP.To4() == nil {
		return nil
	}
	return ipv4.NewPacketConn(uc)
}

// readLoop читает WireGuard-пакеты и распределяет по workers chunk'ами.
//
// Логика: отправляем chunkSize подряд пакетов в один worker, потом переходим
// к следующему. Если текущий worker перегружен (канал полный) — немедленно
// ищем свободный worker и начинаем новый chunk на нём. Порядок и пропускная
// способность зависят от потерь, очередей и задержек отдельных путей.
func (d *Dispatcher) readLoop() {
	defer d.wg.Done()
	if batchConn := localIPv4BatchConn(d.localConn); batchConn != nil {
		d.readBatchLoop(batchConn)
		return
	}

	for {
		if err := d.ctx.Err(); err != nil {
			return
		}

		pkt := getPktBuf(2048)

		n, addr, err := d.localConn.ReadFrom(pkt)
		if err != nil {
			putPktBuf(pkt)
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		pkt = pkt[:n]

		d.clientAddr.Store(&addr)
		d.stats.TotalBytesUp.Add(int64(n))
		d.dispatchPacket(pkt)
	}
}

func (d *Dispatcher) readBatchLoop(batchConn *ipv4.PacketConn) {
	messages := make([]ipv4.Message, localRelayBatchSize)
	for i := range messages {
		messages[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	for {
		if d.ctx.Err() != nil {
			return
		}
		n, err := batchConn.ReadBatch(messages, 0)
		if n > 0 {
			var batchBytes int64
			var lastAddr net.Addr
			for i := 0; i < n; i++ {
				msg := &messages[i]
				if msg.N > 0 {
					if msg.Addr != nil {
						lastAddr = msg.Addr
					}
					pkt := getPktBuf(msg.N)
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
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func (d *Dispatcher) dispatchPacket(pkt []byte) {
	d.dispatchMu.Lock()
	defer d.dispatchMu.Unlock()
	workersPtr := d.workers.Load()
	if workersPtr == nil || len(*workersPtr) == 0 {
		putPktBuf(pkt)
		return
	}

	ws := *workersPtr
	nw := len(ws)
	wakeGeneration := d.wakeGeneration.Load()
	deviceSleeping := d.deviceSleeping.Load()

	sent := false
	idx := d.rrIndex % nw

	// After wake, a registered worker is only a candidate after its own
	// current-generation keepalive has returned. This keeps stale sockets
	// out of the user-data round robin while healthy workers keep carrying
	// traffic and the remaining sessions reconnect independently.
	for offset := 0; offset < nw; offset++ {
		candidateIdx := (idx + offset) % nw
		candidate := ws[candidateIdx]
		if !workerEligibleForWakeGeneration(candidate, wakeGeneration, deviceSleeping) {
			continue
		}
		if candidate.offerData(pkt) {
			sent = true
			if offset == 0 {
				d.rrCount++
			} else {
				d.rrIndex = candidateIdx
				d.rrCount = 1
			}
			rotate := d.rrCount >= chunkSize
			if rotate {
				d.rrIndex = (candidateIdx + 1) % nw
				d.rrCount = 0
			}
		}
		if sent {
			break
		}
	}

	if !sent {
		// Все workers перегружены — сдвигаем указатель, пакет дропается
		d.rrIndex = (idx + 1) % nw
		d.rrCount = 0
		putPktBuf(pkt)
	}
}

func (d *Dispatcher) writeLoop() {
	defer d.wg.Done()
	if batchConn := localIPv4BatchConn(d.localConn); batchConn != nil {
		d.writeBatchLoop(batchConn)
		return
	}

	for {
		select {
		case <-d.ctx.Done():
			return
		case pkt := <-d.ReturnCh:
			d.downlinkOrder.Observe(pkt)
			addrPtr := d.clientAddr.Load()
			if addrPtr == nil {
				putPktBuf(pkt)
				continue
			}
			addr := *addrPtr
			if _, err := d.localConn.WriteTo(pkt, addr); err != nil {
				if d.ctx.Err() != nil {
					putPktBuf(pkt)
					return
				}
			}
			d.stats.TotalBytesDown.Add(int64(len(pkt)))
			putPktBuf(pkt)
		}
	}
}

func (d *Dispatcher) writeBatchLoop(batchConn *ipv4.PacketConn) {
	pkts := make([][]byte, localRelayBatchSize)
	messages := make([]ipv4.Message, localRelayBatchSize)
	buffers := make([][]byte, localRelayBatchSize)

	for {
		var first []byte
		select {
		case <-d.ctx.Done():
			return
		case p := <-d.ReturnCh:
			first = p
		}

		pkts[0] = first
		count := 1
	drainLoop:
		for count < localRelayBatchSize {
			select {
			case p := <-d.ReturnCh:
				pkts[count] = p
				count++
			default:
				break drainLoop
			}
		}

		addrPtr := d.clientAddr.Load()
		if addrPtr == nil {
			for i := 0; i < count; i++ {
				putPktBuf(pkts[i])
				pkts[i] = nil
			}
			continue
		}
		addr := *addrPtr

		var totalBytes int64
		for i := 0; i < count; i++ {
			d.downlinkOrder.Observe(pkts[i])
			totalBytes += int64(len(pkts[i]))
		}

		var writeErr error
		if count == 1 {
			_, writeErr = d.localConn.WriteTo(pkts[0], addr)
		} else {
			for i := 0; i < count; i++ {
				buffers[i] = pkts[i]
				messages[i] = ipv4.Message{
					Buffers: buffers[i : i+1],
					Addr:    addr,
				}
			}
			sent := 0
			for sent < count {
				n, err := batchConn.WriteBatch(messages[sent:count], 0)
				if n > 0 {
					sent += n
				}
				if err != nil {
					writeErr = err
					break
				}
				if n == 0 {
					break
				}
			}
			for i := 0; i < count; i++ {
				buffers[i] = nil
				messages[i] = ipv4.Message{}
			}
		}

		for i := 0; i < count; i++ {
			putPktBuf(pkts[i])
			pkts[i] = nil
		}
		if writeErr != nil && d.ctx.Err() != nil {
			return
		}
		d.stats.TotalBytesDown.Add(totalBytes)
	}
}
