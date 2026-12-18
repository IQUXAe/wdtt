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

	"cake-net/proto"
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
	keepaliveInterval            = 2 * time.Second
	workerWakeProbeRetryInterval = 3 * time.Second
	workerWakeProbeTimeout       = 12 * time.Second
	healthMonitorSuspendGap      = 30 * time.Second
)

func filterNonUDPCandidates(candidates []turnEndpoint) []turnEndpoint {
	filtered := candidates[:0]
	for _, c := range candidates {
		if c.Transport != turnTransportUDP {
			filtered = append(filtered, c)
		}
	}
	return filtered
}

func bindSessionAutoLease(
	ctx context.Context,
	tp *TurnParams,
	candidates []turnEndpoint,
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
	if len(tp.WrapKey) != proto.ObfsKeyLen {
		return fmt.Errorf("FATAL_AUTH: отсутствует obfs_key")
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

	ctx, autoLease, startupTimer, candidates, releaseLease, err := bindSessionAutoLease(ctx, tp, candidates)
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
) (*proto.WorkerCipher, time.Duration, error) {
	if autoLease != nil {
		autoLease.setStage("hello")
	}
	helloStarted := time.Now()
	keys, helloErr := AuthenticateSession(
		sessCtx, sel.relay, peer, tp.WrapKey, tp.Profile,
		transportSession, uint16(sessionID), d.workerAttempt.Add(1),
	)
	if helloErr != nil {
		errStr := helloErr.Error()
		if strings.Contains(errStr, "FATAL_AUTH") || strings.Contains(errStr, "FATAL_TRANSPORT") || strings.Contains(errStr, "WRAP_AUTH_TIMEOUT") {
			return nil, 0, helloErr
		}
		return nil, 0, fmt.Errorf("подключение канала: %w", helloErr)
	}
	wc, err := proto.NewWorkerCipher(keys, uint16(sessionID), true)
	if err != nil {
		return nil, 0, fmt.Errorf("FATAL_TRANSPORT: worker cipher: %w", err)
	}
	if autoLease != nil {
		if !startupTimer.Stop() || ctx.Err() != nil {
			return nil, 0, context.DeadlineExceeded
		}
		if !autoLease.accept() {
			return nil, 0, context.Canceled
		}
		if sel.masque != "" {
			tp.Masque.markPreferred(sel.masque)
		}
	}
	return wc, time.Since(helloStarted), nil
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

	wc, initialRTT, err := authenticateSessionHello(ctx, sessCtx, tp, peer, d, sessionID, transportSession, sel, autoLease, startupTimer)
	if err != nil {
		return err
	}
	log.Printf("[HEALTH] сервер ответил на приветствие (Cake %s, %s)", proto.CakeVersion, proto.CipherName(wc.CipherSuite()))
	if onReady != nil {
		onReady()
	}
	stats.ActiveConnections.Add(1)
	globalActiveConnections.Add(1)
	defer func() { stats.ActiveConnections.Add(-1); globalActiveConnections.Add(-1) }()
	log.Printf("[ВОРКЕР #%d] [READY] Туннель готов к работе ✓", sessionID)

	slot := registerWorkerSlot(sessCtx, d, sessionID, sel, autoLease, initialRTT)
	defer d.Unregister(slot)
	return runSessionWorkerLoops(sessCtx, sessCancel, &sessionWg, d, slot, sessionID, sel, peer, wc)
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
	wc *proto.WorkerCipher,
) error {
	var lastServerRxAt atomic.Int64
	lastServerRxAt.Store(time.Now().UnixNano())
	var wakeReauthentication atomic.Bool
	writer := newSessionWriter(sel.relay, peer, wc, slot)

	var proxyWg sync.WaitGroup
	proxyWg.Add(5)
	go runKeepaliveLoop(sessCtx, sessCancel, &proxyWg, writer.sendKeepaliveAndTelemetry)
	go runSessionWakeMonitor(sessCtx, sessCancel, &proxyWg, slot, sessionID, writer.sendKeepaliveAndTelemetry, &wakeReauthentication)
	go runSessionHealthMonitor(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, &lastServerRxAt)
	go runSessionSendLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, writer)
	go runSessionRecvLoop(sessCtx, sessCancel, &proxyWg, d, slot, sessionID, sel.relay, wc, &lastServerRxAt)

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
		SendCh:    make(chan outboundFrame, workerSendBuf),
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
