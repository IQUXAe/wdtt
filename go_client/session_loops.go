package main

import (
	"context"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
	"github.com/pion/turn/v5"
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
				log.Printf("[ВОРКЕР #%d] [HEALTH] канал не ответил после пробуждения, переподключаем только этот воркер", sessionID)
			} else {
				wakeReauthentication.Store(true)
				log.Printf("[ВОРКЕР #%d] [WAKE_RECHECK] Ответ keepalive не подтверждён; переподключаем канал", sessionID)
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
				log.Printf("[ВОРКЕР #%d] [HEALTH] сервер не отвечает %.0f сек, перезапуск воркера", sessionID, now.Sub(lastRx).Seconds())
				cancel()
				return
			}
			if stalledFor, stalled := d.claimStalledUserTraffic(now, unansweredUserTrafficTimeout); stalled {
				log.Printf("[ВОРКЕР #%d] [HEALTH] отправлен трафик, но ответа сервера нет %.0f сек, перезапуск воркера", sessionID, stalledFor.Seconds())
				cancel()
				return
			}
		}
	}
}

func drainSessionSendBatch(sendCh <-chan outboundFrame, batch []outboundFrame, start int) int {
	for start < len(batch) {
		select {
		case f, ok := <-sendCh:
			if !ok {
				return start
			}
			batch[start] = f
			start++
		default:
			return start
		}
	}
	return start
}

func runSessionSendLoop(
	ctx context.Context,
	cancel context.CancelFunc,
	wg *sync.WaitGroup,
	d *Dispatcher,
	slot *WorkerSlot,
	sessionID int,
	writer *sessionWriter,
) {
	defer wg.Done()
	defer cancel()
	batch := make([]outboundFrame, turnUDPWriteBatchSize)
	for {
		var first outboundFrame
		select {
		case <-ctx.Done():
			return
		case f, ok := <-slot.SendCh:
			if !ok {
				return
			}
			first = f
		}
		batch[0] = first
		count := drainSessionSendBatch(slot.SendCh, batch, 1)

		hasUser := false
		for i := 0; i < count; i++ {
			if batch[i].frameType == proto.FrameL3IP && isUserTrafficIPPacket(batch[i].payload) {
				hasUser = true
				break
			}
		}
		writeErr := writer.writeBatch(batch[:count])
		for i := 0; i < count; i++ {
			if batch[i].poolBuf != nil {
				proto.PutPacketBuf(batch[i].poolBuf)
			}
			batch[i] = outboundFrame{}
		}
		if writeErr != nil {
			log.Printf("[ВОРКЕР #%d] Ошибка Writer: %v", sessionID, writeErr)
			return
		}
		if hasUser && d.needsUserTrafficTimestamp() {
			d.noteUserTrafficSent(time.Now())
		}
	}
}

func notePongRTT(
	d *Dispatcher,
	slot *WorkerSlot,
	txNs int64,
	srvLoss uint16,
	reportedWakeGen *atomic.Uint64,
) {
	slot.ServerLossPm.Store(uint32(srvLoss))
	if rtt := time.Now().UnixNano() - txNs; rtt > 0 && rtt < int64(30*time.Second) {
		slot.LastRTTNs.Store(proto.SmoothRTTNs(slot.LastRTTNs.Load(), rtt))
	}
	generation := d.wakeGeneration.Load()
	if generation > 0 {
		d.acknowledgeWorkerWake(slot, generation)
	}
	firstPong := slot.KeepaliveReplySeen.CompareAndSwap(false, true)
	prevGen := reportedWakeGen.Load()
	if firstPong || (generation > prevGen && reportedWakeGen.CompareAndSwap(prevGen, generation)) {
		log.Printf("[HEALTH] сервер ответил на keepalive")
	}
}

func handleSessionFrame(
	ctx context.Context,
	d *Dispatcher,
	slot *WorkerSlot,
	frameType uint8,
	flowID uint32,
	payload []byte,
	reportedWakeGen *atomic.Uint64,
) error {
	switch frameType {
	case proto.FrameL3IP:
		if d.noteUserTrafficResponse() {
			log.Printf("[HEALTH] пользовательский трафик снова получает ответы")
		}
		if !d.hasTUN() {
			return nil
		}
		out := proto.GetPacketBuf(len(payload))
		copy(out, payload)
		select {
		case d.ReturnCh <- out:
		case <-ctx.Done():
			proto.PutPacketBuf(out)
			return ctx.Err()
		}
	case proto.FrameL4Data, proto.FrameL4Window, proto.FrameL4Close, proto.FrameL4UDP:
		if d.streams != nil {
			d.streams.handleFrame(frameType, flowID, payload)
		}
	case proto.FramePong:
		if txNs, srvLoss, ok := proto.DecodePingPong(payload); ok {
			notePongRTT(d, slot, txNs, srvLoss, reportedWakeGen)
		}
	}
	return nil
}

func handleSessionRecvPacket(
	ctx context.Context,
	d *Dispatcher,
	slot *WorkerSlot,
	wc *proto.WorkerCipher,
	raw []byte,
	plainBuf []byte,
	lastServerRxAt *atomic.Int64,
	reportedWakeGen *atomic.Uint64,
) bool {
	if !proto.IsRTPPacket(raw) || proto.IsControlPacket(raw) {
		return true
	}
	plain, gap, err := proto.OpenDataPacket(wc, raw, plainBuf)
	if err != nil {
		return true
	}
	lastServerRxAt.Store(time.Now().UnixNano())
	slot.Loss.Observe(len(plain), gap)
	if slot.queue != nil {
		slot.queue.Received.Add(uint64(len(plain)))
	}
	if generation := d.wakeGeneration.Load(); generation > 0 {
		d.acknowledgeWorkerWake(slot, generation)
	}
	err = proto.ForEachFrame(plain, func(frameType uint8, flowID uint32, payload []byte) error {
		return handleSessionFrame(ctx, d, slot, frameType, flowID, payload, reportedWakeGen)
	})
	return err == nil
}

func runSessionRecvLoop(
	ctx context.Context,
	cancel context.CancelFunc,
	wg *sync.WaitGroup,
	d *Dispatcher,
	slot *WorkerSlot,
	sessionID int,
	relay net.PacketConn,
	wc *proto.WorkerCipher,
	lastServerRxAt *atomic.Int64,
) {
	defer wg.Done()
	defer cancel()
	var reportedWakeGen atomic.Uint64
	if fast, ok := relay.(fastTURNConn); ok {
		fastPlain := make([]byte, proto.DefaultPacketBufSize)
		fast.SetFastRXHandler(func(raw []byte) {
			if !handleSessionRecvPacket(ctx, d, slot, wc, raw, fastPlain, lastServerRxAt, &reportedWakeGen) {
				cancel()
			}
		})
		defer fast.SetFastRXHandler(nil)
	}

	wireBuf := make([]byte, readBufSize+proto.MaxWireOverhead)
	plainBuf := make([]byte, proto.DefaultPacketBufSize)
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
		if !handleSessionRecvPacket(ctx, d, slot, wc, wireBuf[:n], plainBuf, lastServerRxAt, &reportedWakeGen) {
			return
		}
	}
}
