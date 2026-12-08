package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/turn/v5"
	"wdtt.local/proto"
)

const (
	workerSendBuf                = 512
	sessionReadTimeout           = 30 * time.Second
	readDeadlineRefreshInterval  = 5 * time.Second
	keepalivePongTimeout         = 75 * time.Second
	unansweredUserTrafficTimeout = 45 * time.Second
	readBufSize                  = 1600
	socketBufSize                = 2 * 1024 * 1024
	keepaliveInterval            = 15 * time.Second
	workerWakeProbeRetryInterval = 3 * time.Second
	workerWakeProbeTimeout       = 12 * time.Second
	healthMonitorSuspendGap      = 30 * time.Second
)

type turnSelection struct {
	client   *turn.Client
	relay    net.PacketConn
	endpoint turnEndpoint
	masque   warpMasqueProtocol
}

func acquireSessionTURNRelay(
	ctx context.Context,
	candidates []turnEndpoint,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
	sessionID int,
	preferTURNStream bool,
	autoLease *connectionLease,
) (turnSelection, error) {
	if autoLease != nil {
		p := autoLease.path
		var (
			tc    *turn.Client
			relay net.PacketConn
			err   error
		)
		if p.masque != "" {
			tc, relay, err = openTURNAllocationOverMasque(ctx, p.endpoint, peer, creds, tp.Masque, p.masque)
		} else {
			tc, relay, err = openTURNAllocation(ctx, p.endpoint, peer, creds, sessionID, p.front, true)
		}
		if err != nil {
			return turnSelection{}, err
		}
		return turnSelection{client: tc, relay: relay, endpoint: p.endpoint, masque: p.masque}, nil
	}

	directCandidates, masqueCandidates, finalUDPCandidates := turnCandidateStages(candidates, tp.Masque != nil)
	var lastErr error

	for idx, candidate := range directCandidates {
		logDirectTURNCandidate(sessionID, idx, candidate, tp.TLSFrontSNI, preferTURNStream, lastErr)
		tc, relay, err := openTURNAllocation(ctx, candidate, peer, creds, sessionID, tp.TLSFrontSNI, preferTURNStream)
		if err == nil {
			return turnSelection{client: tc, relay: relay, endpoint: candidate}, nil
		}
		lastErr = err
		if isCredentialTURNError(err) {
			return turnSelection{}, err
		}
	}

	if tp.Masque != nil {
		log.Printf("[СЕССИЯ #%d] [MASQUE] Прямые TCP/TLS-пути не сработали; пробуем резерв MASQUE: %v", sessionID, lastErr)
		for _, protocol := range tp.Masque.protocolOrder() {
			if tp.NoUDP && protocol == warpMasqueHTTP3 {
				continue
			}
			for _, candidate := range masqueCandidates {
				log.Printf("[СЕССИЯ #%d] [MASQUE] Пробуем TURN %s (%s) внутри CONNECT-IP %s", sessionID, candidate.label(), candidate.address(), protocol)
				tc, relay, err := openTURNAllocationOverMasque(ctx, candidate, peer, creds, tp.Masque, protocol)
				if err == nil {
					tp.Masque.markPreferred(protocol)
					return turnSelection{client: tc, relay: relay, endpoint: candidate, masque: protocol}, nil
				}
				lastErr = err
				log.Printf("[СЕССИЯ #%d] [MASQUE] %s через %s не сработал: %v", sessionID, candidate.label(), protocol, err)
				if isCredentialTURNError(err) {
					return turnSelection{}, err
				}
			}
		}

		for _, candidate := range finalUDPCandidates {
			log.Printf("[СЕССИЯ #%d] [TURN] Последний резерв после MASQUE: %s (%s), после ошибки: %v", sessionID, candidate.label(), candidate.address(), lastErr)
			tc, relay, err := openTURNAllocation(ctx, candidate, peer, creds, sessionID, tp.TLSFrontSNI, preferTURNStream)
			if err == nil {
				return turnSelection{client: tc, relay: relay, endpoint: candidate}, nil
			}
			lastErr = err
			if isCredentialTURNError(err) {
				return turnSelection{}, err
			}
		}
	}

	if lastErr == nil {
		return turnSelection{}, fmt.Errorf("нет разрешённых путей подключения")
	}
	return turnSelection{}, lastErr
}

func logDirectTURNCandidate(sessionID, idx int, candidate turnEndpoint, frontSNI string, preferStream bool, lastErr error) {
	switch {
	case !preferStream && idx == 0:
		log.Printf("[СЕССИЯ #%d] TURN %s (%s)", sessionID, candidate.label(), candidate.address())
	case !preferStream:
		log.Printf("[СЕССИЯ #%d] [TURN] Резервный путь %s (%s) после ошибки: %v", sessionID, candidate.label(), candidate.address(), lastErr)
	case idx == 0:
		log.Printf("[СЕССИЯ #%d] [TURN] Путь %s (%s), %s", sessionID, candidate.label(), candidate.address(), turnPathSNI(candidate, frontSNI, true))
	default:
		log.Printf("[СЕССИЯ #%d] [TURN] Резервный путь %s (%s), %s, после ошибки: %v", sessionID, candidate.label(), candidate.address(), turnPathSNI(candidate, frontSNI, true), lastErr)
	}
}

func RunSession(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	onReady func(),
	sessionID int,
	creds *Credentials,
	transportSession string,
	stats *Stats,
	preferTURNStream bool,
	turnCandidateRetry int,
	onTURNAllocated func(),
) (sessionErr error) {
	if len(tp.WrapKey) != proto.WrapKeyLen {
		return fmt.Errorf("FATAL_AUTH: отсутствует ObfsKey")
	}
	if len(creds.TurnURLs) == 0 {
		return fmt.Errorf("нет TURN URL в учетных данных")
	}
	candidates := sessionTURNCandidatesForAttempt(creds.TurnURLs, sessionID, turnCandidateRetry, tp, preferTURNStream)
	if len(candidates) == 0 {
		return fmt.Errorf("нет пригодных TURN URL в учетных данных")
	}

	var autoLease *connectionLease
	var startupTimer *time.Timer
	if tp.Auto != nil {
		outerCtx := ctx
		var acquireErr error
		autoLease, acquireErr = tp.Auto.acquire(ctx, connectionPaths(candidates, tp, tp.NoUDP))
		if acquireErr != nil {
			return acquireErr
		}
		defer func() {
			failure := sessionErr
			if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
				failure = context.DeadlineExceeded
			}
			autoLease.finish(failure, outerCtx.Err() != nil)
		}()
		var cancelCause context.CancelCauseFunc
		ctx, cancelCause = context.WithCancelCause(ctx)
		attemptCancel := func() { cancelCause(context.Canceled) }
		autoLease.bind(attemptCancel)
		defer attemptCancel()
		// Includes Allocate, relay handshake, and authenticated hello.
		budget := 30 * time.Second
		if autoLease.path.masque != "" {
			budget = 60 * time.Second
		}
		startupTimer = time.AfterFunc(budget, func() { cancelCause(context.DeadlineExceeded) })
		defer startupTimer.Stop()
		candidates = []turnEndpoint{autoLease.path.endpoint}
	}
	if tp.NoUDP {
		filtered := candidates[:0]
		for _, c := range candidates {
			if c.Transport != turnTransportUDP {
				filtered = append(filtered, c)
			}
		}
		candidates = filtered
	}

	sel, err := acquireSessionTURNRelay(ctx, candidates, tp, peer, creds, sessionID, preferTURNStream, autoLease)
	if err != nil {
		return err
	}
	defer sel.relay.Close()

	if onTURNAllocated != nil {
		onTURNAllocated()
	}
	if sel.masque != "" {
		log.Printf("[СЕССИЯ #%d] Relay: %s через TURN %s внутри MASQUE %s ✓", sessionID, sel.relay.LocalAddr(), sel.endpoint.label(), sel.masque)
	} else {
		log.Printf("[СЕССИЯ #%d] Relay: %s через TURN %s", sessionID, sel.relay.LocalAddr(), sel.endpoint.label())
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	var sessionWg sync.WaitGroup
	sessionWg.Add(1)
	go runTURNBindingLoop(sessCtx, &sessionWg, sel.client)

	stopRelay := context.AfterFunc(sessCtx, func() { _ = sel.relay.SetDeadline(time.Now()) })
	defer stopRelay()
	defer func() {
		sessCancel()
		_ = sel.relay.Close()
		sessionWg.Wait()
	}()

	obfsCfg := proto.NewObfsConfig()
	obfsWrite := proto.NewObfsState()

	if autoLease != nil {
		autoLease.setStage("hello")
	}
	helloErr := SendHello(
		sessCtx, sel.relay, peer, tp.WrapKey, obfsCfg, obfsWrite,
		transportSession,
		proto.Worker{Slot: uint32(sessionID), Attempt: d.workerAttempt.Add(1)},
	)
	if helloErr != nil {
		errStr := helloErr.Error()
		if strings.Contains(errStr, "FATAL_AUTH") || strings.Contains(errStr, "FATAL_TRANSPORT") || strings.Contains(errStr, "WRAP_AUTH_TIMEOUT") {
			return helloErr
		}
		return fmt.Errorf("подключение канала: %w", helloErr)
	}
	if autoLease != nil {
		if !startupTimer.Stop() || ctx.Err() != nil {
			return context.DeadlineExceeded
		}
		if !autoLease.accept() {
			return context.Canceled
		}
		if sel.masque != "" {
			tp.Masque.markPreferred(sel.masque)
		}
	}
	log.Printf("[HEALTH] сервер ответил на приветствие")

	if onReady != nil {
		onReady()
	}

	stats.ActiveConnections.Add(1)
	globalActiveConnections.Add(1)
	defer func() {
		stats.ActiveConnections.Add(-1)
		globalActiveConnections.Add(-1)
	}()
	log.Printf("[ВОРКЕР #%d] [READY] Туннель готов к работе ✓", sessionID)

	confirmedPath := connectionPath{endpoint: sel.endpoint, masque: sel.masque}.kind()
	if autoLease != nil {
		confirmedPath = autoLease.path.kind()
	}
	slot := &WorkerSlot{
		pathKind:  confirmedPath,
		ID:        sessionID,
		SendCh:    make(chan []byte, workerSendBuf),
		WakeCh:    make(chan uint64, 1),
		SleepCh:   make(chan struct{}, 1),
		WakeAckCh: make(chan uint64, 1),
	}
	var measuredPackets <-chan proto.TimedDatagram
	if proto.MetricsEnabled.Load() {
		slot.queue = proto.NewTransportQueue(workerSendBuf)
		measuredPackets = slot.queue.Items
		go slot.queue.Run(sessCtx, "client_uplink", experimentStandard)
	}
	d.Register(slot)
	d.acknowledgeWorkerWake(slot, d.wakeGeneration.Load())
	defer d.Unregister(slot)

	var lastServerRxAt atomic.Int64
	lastServerRxAt.Store(time.Now().UnixNano())
	var wakeReauthentication atomic.Bool

	var relayWriteMu sync.Mutex
	wireWriteBuf := make([]byte, 0, readBufSize+proto.MaxWireOverhead)
	writeControl := func(payload []byte, timeout time.Duration) error {
		relayWriteMu.Lock()
		defer relayWriteMu.Unlock()
		wire, err := proto.SealControl(wireWriteBuf[:0], tp.WrapKey, payload, obfsCfg, obfsWrite)
		if err != nil {
			return err
		}
		wireWriteBuf = wire[:0]
		_ = sel.relay.SetWriteDeadline(time.Now().Add(timeout))
		_, err = sel.relay.WriteTo(wire, peer)
		_ = sel.relay.SetWriteDeadline(time.Time{})
		return err
	}
	writeData := func(wgPacket []byte, _ time.Duration) error {
		relayWriteMu.Lock()
		defer relayWriteMu.Unlock()
		wire, err := proto.MaskData(wireWriteBuf[:0], tp.WrapKey, wgPacket, obfsCfg, obfsWrite)
		if err != nil {
			return err
		}
		wireWriteBuf = wire[:0]
		_, err = sel.relay.WriteTo(wire, peer)
		return err
	}
	writeKeepalive := func(_ time.Time) bool {
		return writeControl([]byte{proto.KeepaliveByte}, 5*time.Second) == nil
	}

	var proxyWg sync.WaitGroup
	proxyWg.Add(5)
	go runKeepaliveLoop(sessCtx, sessCancel, &proxyWg, writeKeepalive)
	go runSessionWakeMonitor(sessCtx, sessCancel, &proxyWg, slot, sessionID, writeKeepalive, &wakeReauthentication)
	go runSessionHealthMonitor(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, &lastServerRxAt)
	go runSessionSendLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, measuredPackets, writeData)
	go runSessionRecvLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, sel.relay, tp.WrapKey, &lastServerRxAt)

	proxyWg.Wait()
	sessCancel()
	sessionWg.Wait()
	log.Printf("[СЕССИЯ #%d] Завершена", sessionID)

	if wakeReauthentication.Load() {
		return errWorkerWakeReauthentication
	}
	return nil
}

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

func runSessionSendLoop(
	ctx context.Context,
	cancel context.CancelFunc,
	wg *sync.WaitGroup,
	d *Dispatcher,
	slot *WorkerSlot,
	sessionID int,
	measuredPackets <-chan proto.TimedDatagram,
	writeData func([]byte, time.Duration) error,
) {
	defer wg.Done()
	defer cancel()
	for {
		var pkt []byte
		select {
		case <-ctx.Done():
			return
		case queued := <-measuredPackets:
			slot.queue.NoteDequeue(queued)
			pkt = queued.Data
		case p, ok := <-slot.SendCh:
			if !ok {
				return
			}
			pkt = p
		}
		userTraffic := d.isUserPacket(pkt)
		var writeStarted time.Time
		if slot.queue != nil {
			writeStarted = time.Now()
		}
		writeErr := writeData(pkt, sessionReadTimeout)
		if slot.queue != nil {
			slot.queue.NoteWrite(writeStarted, len(pkt), writeErr)
		}
		putPktBuf(pkt)
		if writeErr != nil {
			log.Printf("[ВОРКЕР #%d] Ошибка Writer: %v", sessionID, writeErr)
			return
		}
		if userTraffic && d.needsUserTrafficTimestamp() {
			d.noteUserTrafficSent(time.Now())
		}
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
) {
	defer wg.Done()
	defer cancel()
	var reportedWakeGeneration uint64
	noteKeepalivePong := func() {
		generation := d.wakeGeneration.Load()
		if generation > 0 {
			d.acknowledgeWorkerWake(slot, generation)
		}
		firstPong := slot.KeepaliveReplySeen.CompareAndSwap(false, true)
		if firstPong || generation > reportedWakeGeneration {
			reportedWakeGeneration = generation
			log.Printf("[HEALTH] сервер ответил на keepalive")
		}
	}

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
		raw := wireBuf[:n]
		if !proto.IsRTPPacket(raw) {
			continue
		}
		pkt := getPktBuf(2048)
		if proto.IsControlPacket(raw) {
			m, openErr := proto.OpenControl(wrapKey, raw, pkt)
			if openErr != nil {
				putPktBuf(pkt)
				continue
			}
			lastServerRxAt.Store(time.Now().UnixNano())
			if m == 1 && pkt[0] == proto.KeepaliveByte {
				noteKeepalivePong()
			}
			putPktBuf(pkt)
			continue
		}

		m, unmaskErr := proto.UnmaskData(wrapKey, raw, pkt)
		if unmaskErr != nil || !proto.IsWireGuardPacket(pkt[:m]) {
			putPktBuf(pkt)
			continue
		}
		lastServerRxAt.Store(time.Now().UnixNano())
		if slot.queue != nil {
			slot.queue.Received.Add(uint64(m))
		}
		if generation := d.wakeGeneration.Load(); generation > 0 {
			d.acknowledgeWorkerWake(slot, generation)
			if generation > reportedWakeGeneration {
				reportedWakeGeneration = generation
				log.Printf("[HEALTH] сервер ответил пакетом WireGuard")
			}
		}
		if d.isUserPacket(pkt[:m]) && d.noteUserTrafficResponse() {
			log.Printf("[HEALTH] пользовательский трафик снова получает ответы")
		}

		pkt = pkt[:m]
		select {
		case d.ReturnCh <- pkt:
		case <-ctx.Done():
			putPktBuf(pkt)
			return
		}
	}
}
