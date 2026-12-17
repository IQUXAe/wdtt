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
	readBufSize                  = proto.DefaultPacketBufSize
	socketBufSize                = 4 * 1024 * 1024
	keepaliveInterval            = 5 * time.Second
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
	slot *WorkerSlot,
) (writeData func([]byte) error, writeKeepalive func(time.Time) bool) {
	var relayWriteMu sync.Mutex
	wireWriteBuf := make([]byte, 0, readBufSize+proto.MaxWireOverhead)
	var lastWriteDeadline time.Time
	tier := proto.PathTierFromKind(slot.pathKind)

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
		if err := writeControl([]byte{proto.KeepaliveByte}, 5*time.Second); err != nil {
			return false
		}
		_ = writeControl(proto.EncodePathFeedback(tier, slot.LastRTTNs.Load()), 5*time.Second)
		return true
	}
	return writeData, writeKeepalive
}

func bindSessionAutoLease(
	ctx context.Context,
	tp *TurnParams,
	candidates []turnEndpoint,
	preferTURNStream bool,
) (context.Context, *connectionLease, *time.Timer, []turnEndpoint, func(error), error) {
	if tp.Auto == nil {
		return ctx, nil, nil, candidates, func(error) {}, nil
	}
	outerCtx := ctx
	autoLease, err := tp.Auto.acquire(ctx, connectionPaths(candidates, tp, tp.NoUDP))
	if err != nil {
		return ctx, nil, nil, nil, nil, err
	}
	var cancelCause context.CancelCauseFunc
	ctx, cancelCause = context.WithCancelCause(ctx)
	attemptCancel := func() { cancelCause(context.Canceled) }
	autoLease.bind(attemptCancel)
	budget := 30 * time.Second
	if autoLease.path.masque != "" {
		budget = 60 * time.Second
	}
	startupTimer := time.AfterFunc(budget, func() { cancelCause(context.DeadlineExceeded) })
	cleanup := func(sessionErr error) {
		startupTimer.Stop()
		attemptCancel()
		failure := sessionErr
		if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			failure = context.DeadlineExceeded
		}
		autoLease.finish(failure, outerCtx.Err() != nil)
	}
	_ = preferTURNStream
	return ctx, autoLease, startupTimer, []turnEndpoint{autoLease.path.endpoint}, cleanup, nil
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

	ctx, autoLease, startupTimer, candidates, releaseLease, err := bindSessionAutoLease(ctx, tp, candidates, preferTURNStream)
	if err != nil {
		return err
	}
	defer func() { releaseLease(sessionErr) }()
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
	logAllocatedRelay(sessionID, sel)
	return runAuthenticatedSession(ctx, tp, peer, d, onReady, sessionID, transportSession, stats, sel, autoLease, startupTimer)
}

func logAllocatedRelay(sessionID int, sel turnSelection) {
	if sel.masque != "" {
		log.Printf("[СЕССИЯ #%d] Relay: %s через TURN %s внутри MASQUE %s ✓", sessionID, sel.relay.LocalAddr(), sel.endpoint.label(), sel.masque)
		return
	}
	log.Printf("[СЕССИЯ #%d] Relay: %s через TURN %s", sessionID, sel.relay.LocalAddr(), sel.endpoint.label())
}

func authenticateSessionHello(
	ctx, sessCtx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	sessionID int,
	transportSession string,
	sel turnSelection,
	autoLease *connectionLease,
	startupTimer *time.Timer,
) (*proto.ObfsConfig, *proto.ObfsState, time.Duration, error) {
	obfsCfg, obfsWrite := proto.NewObfsConfig(), proto.NewObfsState()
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
			return nil, nil, 0, helloErr
		}
		return nil, nil, 0, fmt.Errorf("подключение канала: %w", helloErr)
	}
	if autoLease != nil {
		if !startupTimer.Stop() || ctx.Err() != nil {
			return nil, nil, 0, context.DeadlineExceeded
		}
		if !autoLease.accept() {
			return nil, nil, 0, context.Canceled
		}
		if sel.masque != "" {
			tp.Masque.markPreferred(sel.masque)
		}
	}
	return obfsCfg, obfsWrite, time.Since(helloStarted), nil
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

	obfsCfg, obfsWrite, initialRTT, err := authenticateSessionHello(ctx, sessCtx, tp, peer, d, sessionID, transportSession, sel, autoLease, startupTimer)
	if err != nil {
		return err
	}
	log.Printf("[HEALTH] сервер ответил на приветствие")
	if onReady != nil {
		onReady()
	}
	stats.ActiveConnections.Add(1)
	globalActiveConnections.Add(1)
	defer func() { stats.ActiveConnections.Add(-1); globalActiveConnections.Add(-1) }()
	log.Printf("[ВОРКЕР #%d] [READY] Туннель готов к работе ✓", sessionID)

	slot := registerWorkerSlot(sessCtx, d, sessionID, sel, autoLease, initialRTT)
	defer d.Unregister(slot)
	return runSessionWorkerLoops(sessCtx, sessCancel, &sessionWg, d, slot, sessionID, sel, peer, tp.WrapKey, obfsCfg, obfsWrite)
}

func runSessionWorkerLoops(
	sessCtx context.Context,
	sessCancel context.CancelFunc,
	sessionWg *sync.WaitGroup,
	d *Dispatcher,
	slot *WorkerSlot,
	sessionID int,
	sel turnSelection,
	peer *net.UDPAddr,
	wrapKey []byte,
	obfsCfg *proto.ObfsConfig,
	obfsWrite *proto.ObfsState,
) error {
	var measuredPackets <-chan proto.TimedDatagram
	if slot.queue != nil {
		measuredPackets = slot.queue.Items
	}
	var lastServerRxAt, lastKeepaliveSentAt atomic.Int64
	lastServerRxAt.Store(time.Now().UnixNano())
	var wakeReauthentication atomic.Bool
	writeData, writeKeepalive := newRelayWriters(sel.relay, peer, wrapKey, obfsCfg, obfsWrite, &lastKeepaliveSentAt, slot)
	batcher, _ := sel.relay.(batchWriteController)

	var proxyWg sync.WaitGroup
	proxyWg.Add(5)
	go runKeepaliveLoop(sessCtx, sessCancel, &proxyWg, writeKeepalive)
	go runSessionWakeMonitor(sessCtx, sessCancel, &proxyWg, slot, sessionID, writeKeepalive, &wakeReauthentication)
	go runSessionHealthMonitor(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, &lastServerRxAt)
	go runSessionSendLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, measuredPackets, writeData, batcher)
	go runSessionRecvLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, sel.relay, wrapKey, &lastServerRxAt, &lastKeepaliveSentAt)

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
