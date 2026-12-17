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

	"wdtt.local/proto"
)

const (
	workerSendBuf                = 512
	sessionReadTimeout           = 30 * time.Second
	readDeadlineRefreshInterval  = 5 * time.Second
	writeDeadlineRefreshInterval = 2 * time.Second
	dataWriteTimeout             = 5 * time.Second
	keepalivePongTimeout         = 75 * time.Second
	unansweredUserTrafficTimeout = 45 * time.Second
	readBufSize                  = 1600
	socketBufSize                = 4 * 1024 * 1024
	keepaliveInterval            = 15 * time.Second
	workerWakeProbeRetryInterval = 3 * time.Second
	workerWakeProbeTimeout       = 12 * time.Second
	healthMonitorSuspendGap      = 30 * time.Second
)

type relayWriters struct {
	writeData      func([]byte) error
	writeKeepalive func(time.Time) bool
}

func filterNonUDPCandidates(candidates []turnEndpoint) []turnEndpoint {
	filtered := candidates[:0]
	for _, c := range candidates {
		if c.Transport != turnTransportUDP {
			filtered = append(filtered, c)
		}
	}
	return filtered
}

func newRelayWriters(
	relay net.PacketConn,
	peer *net.UDPAddr,
	wrapKey []byte,
	obfsCfg *proto.ObfsConfig,
	obfsWrite *proto.ObfsState,
	lastKeepaliveSentAt *atomic.Int64,
) (writeData func([]byte) error, writeKeepalive func(time.Time) bool) {
	var relayWriteMu sync.Mutex
	wireWriteBuf := make([]byte, 0, readBufSize+proto.MaxWireOverhead)
	var lastWriteDeadline time.Time

	writeControl := func(payload []byte, timeout time.Duration) error {
		relayWriteMu.Lock()
		defer relayWriteMu.Unlock()
		wire, err := proto.SealControl(wireWriteBuf[:0], wrapKey, payload, obfsCfg, obfsWrite)
		if err != nil {
			return err
		}
		wireWriteBuf = wire[:0]
		_ = relay.SetWriteDeadline(time.Now().Add(timeout))
		_, err = relay.WriteTo(wire, peer)
		_ = relay.SetWriteDeadline(time.Time{})
		lastWriteDeadline = time.Time{}
		return err
	}
	writeData = func(wgPacket []byte) error {
		relayWriteMu.Lock()
		defer relayWriteMu.Unlock()
		wire, err := proto.MaskData(wireWriteBuf[:0], wrapKey, wgPacket, obfsCfg, obfsWrite)
		if err != nil {
			return err
		}
		wireWriteBuf = wire[:0]
		if now := time.Now(); lastWriteDeadline.IsZero() || now.Sub(lastWriteDeadline) >= writeDeadlineRefreshInterval {
			_ = relay.SetWriteDeadline(now.Add(dataWriteTimeout))
			lastWriteDeadline = now
		}
		_, err = relay.WriteTo(wire, peer)
		return err
	}
	writeKeepalive = func(_ time.Time) bool {
		lastKeepaliveSentAt.Store(time.Now().UnixNano())
		return writeControl([]byte{proto.KeepaliveByte}, 5*time.Second) == nil
	}
	return writeData, writeKeepalive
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
	if tp.RefreshPeer != nil && turnCandidateRetry > 0 {
		if refreshed, rErr := tp.RefreshPeer(ctx); rErr == nil && refreshed != nil {
			peer = refreshed
		}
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
		budget := 30 * time.Second
		if autoLease.path.masque != "" {
			budget = 60 * time.Second
		}
		startupTimer = time.AfterFunc(budget, func() { cancelCause(context.DeadlineExceeded) })
		defer startupTimer.Stop()
		candidates = []turnEndpoint{autoLease.path.endpoint}
	}
	if tp.NoUDP {
		candidates = filterNonUDPCandidates(candidates)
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

	return runAuthenticatedSession(ctx, tp, peer, d, onReady, sessionID, transportSession, stats, sel, autoLease, startupTimer)
}

func runAuthenticatedSession(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	onReady func(),
	sessionID int,
	transportSession string,
	stats *Stats,
	sel turnSelection,
	autoLease *connectionLease,
	startupTimer *time.Timer,
) error {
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
	helloStarted := time.Now()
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

	slot := registerWorkerSlot(sessCtx, d, sessionID, sel, autoLease, time.Since(helloStarted))
	defer d.Unregister(slot)

	var measuredPackets <-chan proto.TimedDatagram
	if slot.queue != nil {
		measuredPackets = slot.queue.Items
	}

	var lastServerRxAt, lastKeepaliveSentAt atomic.Int64
	lastServerRxAt.Store(time.Now().UnixNano())
	var wakeReauthentication atomic.Bool
	writeData, writeKeepalive := newRelayWriters(sel.relay, peer, tp.WrapKey, obfsCfg, obfsWrite, &lastKeepaliveSentAt)

	var proxyWg sync.WaitGroup
	proxyWg.Add(5)
	go runKeepaliveLoop(sessCtx, sessCancel, &proxyWg, writeKeepalive)
	go runSessionWakeMonitor(sessCtx, sessCancel, &proxyWg, slot, sessionID, writeKeepalive, &wakeReauthentication)
	go runSessionHealthMonitor(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, &lastServerRxAt)
	go runSessionSendLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, measuredPackets, writeData)
	go runSessionRecvLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, sel.relay, tp.WrapKey, &lastServerRxAt, &lastKeepaliveSentAt)

	proxyWg.Wait()
	sessCancel()
	sessionWg.Wait()
	log.Printf("[СЕССИЯ #%d] Завершена", sessionID)
	if wakeReauthentication.Load() {
		return errWorkerWakeReauthentication
	}
	return nil
}

func registerWorkerSlot(
	sessCtx context.Context,
	d *Dispatcher,
	sessionID int,
	sel turnSelection,
	autoLease *connectionLease,
	initialRTT time.Duration,
) *WorkerSlot {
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
	if initialRTT > 0 {
		slot.LastRTTNs.Store(initialRTT.Nanoseconds())
	}
	if proto.MetricsEnabled.Load() {
		slot.queue = proto.NewTransportQueue(workerSendBuf)
		go slot.queue.Run(sessCtx, "client_uplink", experimentStandard)
	}
	d.Register(slot)
	d.acknowledgeWorkerWake(slot, d.wakeGeneration.Load())
	return slot
}
