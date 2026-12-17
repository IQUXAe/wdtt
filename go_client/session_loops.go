package main

import (
	"context"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/turn/v5"
	"wdtt.local/proto"
)

func runTURNBindingLoop(ctx context.Context, wg *sync.WaitGroup, tc *turn.Client) {
	defer wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tc.SendBindingRequest()
		}
	}
}

func runKeepaliveLoop(ctx context.Context, cancel context.CancelFunc, wg *sync.WaitGroup, writeKeepalive func(time.Time) bool) {
	defer wg.Done()
	defer cancel()
	if !writeKeepalive(time.Now()) {
		return
	}
	t := time.NewTicker(keepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if !writeKeepalive(now) {
				return
			}
		}
	}
}

func runSessionWakeMonitor(
	ctx context.Context,
	cancel context.CancelFunc,
	wg *sync.WaitGroup,
	slot *WorkerSlot,
	sessionID int,
	writeKeepalive func(time.Time) bool,
	wakeReauthentication *atomic.Bool,
) {
	defer wg.Done()
	runWorkerWakeProbeLoop(
		ctx, slot, writeKeepalive,
		workerWakeProbeTimeout, workerWakeProbeRetryInterval,
		func(_ uint64) {
			if slot.KeepaliveReplySeen.Load() {
				log.Printf("[ВОРКЕР #%d] [HEALTH] канал не ответил на проверки после пробуждения, переподключаем только этот воркер", sessionID)
			} else {
				wakeReauthentication.Store(true)
				log.Printf("[ВОРКЕР #%d] [WAKE_RECHECK] Ответ keepalive не подтверждён; переподключаем канал с новым приветствием", sessionID)
			}
			cancel()
		},
	)
}

func runSessionHealthMonitor(
	ctx context.Context,
	cancel context.CancelFunc,
	wg *sync.WaitGroup,
	d *Dispatcher,
	slot *WorkerSlot,
	sessionID int,
	lastServerRxAt *atomic.Int64,
) {
	defer wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	lastHealthCheckAt := time.Now()
	var schedulerResumeGraceUntil time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := time.Now()
			if now.Sub(lastHealthCheckAt) > healthMonitorSuspendGap {
				schedulerResumeGraceUntil = now.Add(deviceWakeHealthGrace)
			}
			lastHealthCheckAt = now
			if d.shouldSuppressTransportHealth(now) || now.Before(schedulerResumeGraceUntil) {
				continue
			}
			lastRx := time.Unix(0, lastServerRxAt.Load())
			if slot.KeepaliveReplySeen.Load() && now.Sub(lastRx) > keepalivePongTimeout {
				log.Printf("[ВОРКЕР #%d] [HEALTH] сервер не отвечает на keepalive %.0f сек, перезапуск воркера", sessionID, now.Sub(lastRx).Seconds())
				cancel()
				return
			}
			if stalledFor, stalled := d.claimStalledUserTraffic(now, unansweredUserTrafficTimeout); stalled {
				log.Printf("[ВОРКЕР #%d] [HEALTH] отправлен пользовательский трафик, но ответа сервера нет %.0f сек, перезапуск воркера", sessionID, stalledFor.Seconds())
				cancel()
				return
			}
		}
	}
}

type queuedSendItem struct {
	pkt         []byte
	measured    proto.TimedDatagram
	hasMeasured bool
}

func drainSessionSendBatch(
	measuredPackets <-chan proto.TimedDatagram,
	sendCh <-chan []byte,
	batch []queuedSendItem,
	start int,
) int {
	for start < len(batch) {
		select {
		case queued := <-measuredPackets:
			batch[start] = queuedSendItem{pkt: queued.Data, measured: queued, hasMeasured: true}
			start++
		case p, ok := <-sendCh:
			if !ok {
				return start
			}
			batch[start] = queuedSendItem{pkt: p}
			start++
		default:
			return start
		}
	}
	return start
}

func writeSessionSendBatch(
	d *Dispatcher,
	slot *WorkerSlot,
	batch []queuedSendItem,
	writeData func([]byte) error,
	batcher batchWriteController,
) error {
	useBatch := batcher != nil && len(batch) >= 2
	if useBatch {
		batcher.StartWriteBatch()
	}
	var writeErr error
	for i := range batch {
		item := batch[i]
		if item.hasMeasured && slot.queue != nil {
			slot.queue.NoteDequeue(item.measured)
		}
		userTraffic := writeErr == nil && d.isUserPacket(item.pkt)
		var writeStarted time.Time
		if slot.queue != nil {
			writeStarted = time.Now()
		}
		if writeErr == nil {
			writeErr = writeData(item.pkt)
		}
		if slot.queue != nil {
			slot.queue.NoteWrite(writeStarted, len(item.pkt), writeErr)
		}
		proto.PutPacketBuf(item.pkt)
		batch[i] = queuedSendItem{}
		if writeErr == nil && userTraffic && d.needsUserTrafficTimestamp() {
			d.noteUserTrafficSent(time.Now())
		}
	}
	if useBatch {
		if flushErr := batcher.FlushWriteBatch(); flushErr != nil && writeErr == nil {
			writeErr = flushErr
		}
	}
	return writeErr
}

func runSessionSendLoop(
	ctx context.Context,
	cancel context.CancelFunc,
	wg *sync.WaitGroup,
	d *Dispatcher,
	slot *WorkerSlot,
	sessionID int,
	measuredPackets <-chan proto.TimedDatagram,
	writeData func([]byte) error,
	batcher batchWriteController,
) {
	defer wg.Done()
	defer cancel()
	batch := make([]queuedSendItem, turnUDPWriteBatchSize)
	for {
		var first queuedSendItem
		select {
		case <-ctx.Done():
			return
		case queued := <-measuredPackets:
			first = queuedSendItem{pkt: queued.Data, measured: queued, hasMeasured: true}
		case p, ok := <-slot.SendCh:
			if !ok {
				return
			}
			first = queuedSendItem{pkt: p}
		}
		batch[0] = first
		count := 1
		if batcher != nil {
			count = drainSessionSendBatch(measuredPackets, slot.SendCh, batch, 1)
		}
		if writeErr := writeSessionSendBatch(d, slot, batch[:count], writeData, batcher); writeErr != nil {
			log.Printf("[ВОРКЕР #%d] Ошибка Writer: %v", sessionID, writeErr)
			return
		}
	}
}

func noteKeepalivePong(d *Dispatcher, slot *WorkerSlot, lastKeepaliveSentAt *atomic.Int64, reportedWakeGeneration *uint64) {
	recordKeepaliveRTT(lastKeepaliveSentAt, slot)
	generation := d.wakeGeneration.Load()
	if generation > 0 {
		d.acknowledgeWorkerWake(slot, generation)
	}
	firstPong := slot.KeepaliveReplySeen.CompareAndSwap(false, true)
	if firstPong || generation > *reportedWakeGeneration {
		*reportedWakeGeneration = generation
		log.Printf("[HEALTH] сервер ответил на keepalive")
	}
}

func handleSessionRecvPacket(
	ctx context.Context,
	d *Dispatcher,
	slot *WorkerSlot,
	wrapKey, raw []byte,
	lastServerRxAt, lastKeepaliveSentAt *atomic.Int64,
	reportedWakeGeneration *uint64,
) bool {
	if !proto.IsRTPPacket(raw) {
		return true
	}
	pkt := proto.GetPacketBuf(2048)
	if proto.IsControlPacket(raw) {
		m, openErr := proto.OpenControl(wrapKey, raw, pkt)
		if openErr == nil {
			lastServerRxAt.Store(time.Now().UnixNano())
			if m == 1 && pkt[0] == proto.KeepaliveByte {
				noteKeepalivePong(d, slot, lastKeepaliveSentAt, reportedWakeGeneration)
			}
		}
		proto.PutPacketBuf(pkt)
		return true
	}
	m, unmaskErr := proto.UnmaskData(wrapKey, raw, pkt)
	if unmaskErr != nil || !proto.IsWireGuardPacket(pkt[:m]) {
		proto.PutPacketBuf(pkt)
		return true
	}
	lastServerRxAt.Store(time.Now().UnixNano())
	if slot.queue != nil {
		slot.queue.Received.Add(uint64(m))
	}
	if generation := d.wakeGeneration.Load(); generation > 0 {
		d.acknowledgeWorkerWake(slot, generation)
		if generation > *reportedWakeGeneration {
			*reportedWakeGeneration = generation
			log.Printf("[HEALTH] сервер ответил пакетом WireGuard")
		}
	}
	if d.isUserPacket(pkt[:m]) && d.noteUserTrafficResponse() {
		log.Printf("[HEALTH] пользовательский трафик снова получает ответы")
	}
	select {
	case d.ReturnCh <- pkt[:m]:
		return true
	case <-ctx.Done():
		proto.PutPacketBuf(pkt)
		return false
	}
}

func runSessionRecvLoop(
	ctx context.Context,
	cancel context.CancelFunc,
	wg *sync.WaitGroup,
	d *Dispatcher,
	slot *WorkerSlot,
	sessionID int,
	relay net.PacketConn,
	wrapKey []byte,
	lastServerRxAt *atomic.Int64,
	lastKeepaliveSentAt *atomic.Int64,
) {
	defer wg.Done()
	defer cancel()
	var reportedWakeGeneration uint64
	wireBuf := make([]byte, readBufSize+proto.MaxWireOverhead)
	var lastDeadline time.Time
	for {
		if now := time.Now(); lastDeadline.IsZero() || now.Sub(lastDeadline) >= readDeadlineRefreshInterval {
			_ = relay.SetReadDeadline(now.Add(sessionReadTimeout))
			lastDeadline = now
		}
		n, _, readErr := relay.ReadFrom(wireBuf)
		if readErr != nil {
			if ctx.Err() != nil {
				return
			}
			if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
				lastDeadline = time.Time{}
				continue
			}
			log.Printf("[ВОРКЕР #%d] Ошибка Reader: %v", sessionID, readErr)
			return
		}
		if !handleSessionRecvPacket(ctx, d, slot, wrapKey, wireBuf[:n], lastServerRxAt, lastKeepaliveSentAt, &reportedWakeGeneration) {
			return
		}
	}
}
