package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wdtt.local/proto"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const (
	workerSendBuf                = 128
	sessionReadTimeout           = 30 * time.Second
	keepalivePongTimeout         = 75 * time.Second
	unansweredUserTrafficTimeout = 45 * time.Second
	readBufSize                  = 1600
	socketBufSize                = 625 * 1024
	keepaliveInterval            = 15 * time.Second
	workerWakeProbeRetryInterval = 3 * time.Second
	workerWakeProbeTimeout       = 12 * time.Second
	healthMonitorSuspendGap      = 30 * time.Second
)

func runWorkerWakeProbeLoop(
	ctx context.Context,
	slot *WorkerSlot,
	writeKeepalive func(time.Time) bool,
	timeout time.Duration,
	retryInterval time.Duration,
	onExpired func(uint64),
) {
	if slot == nil || slot.WakeCh == nil || writeKeepalive == nil {
		return
	}
	if timeout <= 0 {
		timeout = workerWakeProbeTimeout
	}
	if retryInterval <= 0 || retryInterval >= timeout {
		retryInterval = timeout
	}

	var activeGeneration uint64
	var timeoutTimer *time.Timer
	var retryTicker *time.Ticker
	var timeoutCh <-chan time.Time
	var retryCh <-chan time.Time
	stopProbe := func() {
		activeGeneration = 0
		if timeoutTimer != nil {
			if !timeoutTimer.Stop() {
				select {
				case <-timeoutTimer.C:
				default:
				}
			}
			timeoutTimer = nil
		}
		if retryTicker != nil {
			retryTicker.Stop()
			retryTicker = nil
		}
		timeoutCh = nil
		retryCh = nil
	}
	drainAcks := func() {
		if slot.WakeAckCh == nil {
			return
		}
		for {
			select {
			case <-slot.WakeAckCh:
			default:
				return
			}
		}
	}
	startProbe := func(generation uint64) bool {
		stopProbe()
		drainAcks()
		activeGeneration = generation
		if !writeKeepalive(time.Now()) {
			return false
		}
		timeoutTimer = time.NewTimer(timeout)
		timeoutCh = timeoutTimer.C
		if retryInterval < timeout {
			retryTicker = time.NewTicker(retryInterval)
			retryCh = retryTicker.C
		}
		return true
	}

	defer stopProbe()
	for {
		select {
		case <-ctx.Done():
			return
		case <-slot.SleepCh:
			// A wake probe is meaningful only while the device remains awake.
			// Cancelling it here prevents an intentional second sleep from being
			// misclassified as a dead transport path.
			stopProbe()
			drainAcks()
		case generation := <-slot.WakeCh:
			if generation == 0 || slot.WakeVerifiedGeneration.Load() >= generation {
				continue
			}
			if !slot.KeepaliveReplySeen.Load() {
				// Without an observed pong, an idle old server cannot prove this
				// socket on wake. Reauthenticate just this worker; the new GETCONF
				// response verifies its replacement without a keepalive deadlock.
				if onExpired != nil {
					onExpired(generation)
				}
				return
			}
			if !startProbe(generation) {
				if onExpired != nil {
					onExpired(generation)
				}
				return
			}
		case generation := <-slot.WakeAckCh:
			if activeGeneration != 0 && generation >= activeGeneration {
				stopProbe()
			}
		case now := <-retryCh:
			if activeGeneration != 0 && !writeKeepalive(now) {
				generation := activeGeneration
				if onExpired != nil {
					onExpired(generation)
				}
				return
			}
		case <-timeoutCh:
			generation := activeGeneration
			// If the final pong and the timeout became ready together, prefer the
			// pong. Otherwise select could randomly discard a transport that did
			// answer within the probe window.
			if slot.WakeAckCh != nil {
				select {
				case acknowledged := <-slot.WakeAckCh:
					if generation != 0 && acknowledged >= generation {
						stopProbe()
						continue
					}
				default:
				}
			}
			if generation != 0 && onExpired != nil {
				onExpired(generation)
			}
			return
		}
	}
}

var errWorkerWakeReauthentication = errors.New("worker wake reauthentication")

// NullLoggerFactory подавляет логи pion
type NullLoggerFactory struct{}

func (n *NullLoggerFactory) NewLogger(_ string) logging.LeveledLogger { return &NullLogger{} }

type NullLogger struct{}

func (n *NullLogger) Trace(_ string)                    {}
func (n *NullLogger) Tracef(_ string, _ ...interface{}) {}
func (n *NullLogger) Debug(_ string)                    {}
func (n *NullLogger) Debugf(_ string, _ ...interface{}) {}
func (n *NullLogger) Info(_ string)                     {}
func (n *NullLogger) Infof(_ string, _ ...interface{})  {}
func (n *NullLogger) Warn(_ string)                     {}
func (n *NullLogger) Warnf(_ string, _ ...interface{})  {}
func (n *NullLogger) Error(_ string)                    {}
func (n *NullLogger) Errorf(_ string, _ ...interface{}) {}

// connectedUDPConn — обёртка для connected UDP socket → PacketConn
type connectedUDPConn struct{ *net.UDPConn }

func (c *connectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

// splitFirstWriteConn fragments the first STUN request so its magic cookie
// crosses TCP segment boundaries. Some shallow DPI rules classify plain TURN
// by looking only at the first segment. This wrapper is enabled exclusively by
// stream-first connection modes; ordinary mode keeps the original writes.
type splitFirstWriteConn struct {
	net.Conn
	splitAt int
	delay   time.Duration
	done    atomic.Bool
}

func writeFull(conn net.Conn, payload []byte) (int, error) {
	total := 0
	for len(payload) > 0 {
		n, err := conn.Write(payload)
		total += n
		payload = payload[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (conn *splitFirstWriteConn) Write(payload []byte) (int, error) {
	if !conn.done.CompareAndSwap(false, true) || len(payload) <= conn.splitAt {
		return conn.Conn.Write(payload)
	}
	first, err := writeFull(conn.Conn, payload[:conn.splitAt])
	if err != nil {
		return first, err
	}
	if conn.delay > 0 {
		time.Sleep(conn.delay)
	}
	second, err := writeFull(conn.Conn, payload[conn.splitAt:])
	return first + second, err
}

func normalizeTURNFrontSNI(value string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(value))
	if host == "" {
		return "", nil
	}
	if len(host) > 253 || net.ParseIP(host) != nil || strings.HasPrefix(host, ".") ||
		strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("ожидалось доменное имя длиной до 253 символов")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("ожидалось доменное имя как ya.ru")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("некорректная метка домена")
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return "", fmt.Errorf("разрешены только латинские буквы, цифры, дефис и точки")
			}
		}
	}
	return host, nil
}

func verifyTURNPeerCertificate(state tls.ConnectionState, hostname string, roots *x509.CertPool) error {
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("TURN TLS не прислал сертификат")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		Roots:         roots,
		DNSName:       hostname,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("проверка цепочки сертификата TURN TLS: %w", err)
	}
	return nil
}

func turnTLSConfig(endpoint turnEndpoint, frontSNI string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	serverName := endpoint.Host
	if frontSNI != "" {
		serverName = frontSNI
	}
	if net.ParseIP(serverName) == nil {
		config.ServerName = serverName
	}

	// При подмене SNI имя сертификата ожидаемо относится к TURN-узлу, а не к
	// домену белого списка. VerifyConnection проверяет цепочку И настоящее
	// имя TURN-узла из реквизитов; frontSNI не является доверенной личностью.
	if frontSNI != "" && !strings.EqualFold(frontSNI, endpoint.Host) {
		config.InsecureSkipVerify = true // проверка перенесена в VerifyConnection
		config.VerifyConnection = func(state tls.ConnectionState) error {
			return verifyTURNPeerCertificate(state, endpoint.Host, nil)
		}
	}
	return config
}

func turnPathSNI(endpoint turnEndpoint, frontSNI string, rtMode bool) string {
	if endpoint.Transport != turnTransportTLS {
		if endpoint.Transport == turnTransportTCP && rtMode {
			return "SNI не применяется, первый STUN-запрос разделён для DPI"
		}
		return "SNI не применяется"
	}
	if frontSNI != "" {
		return "SNI=" + frontSNI
	}
	if net.ParseIP(endpoint.Host) == nil {
		return "SNI=" + endpoint.Host
	}
	return "без SNI"
}

func openTURNAllocation(
	ctx context.Context,
	endpoint turnEndpoint,
	peer *net.UDPAddr,
	creds *Credentials,
	sessionID int,
	frontSNI string,
	splitTCPFirstWrite bool,
) (*turn.Client, net.PacketConn, error) {
	turnAddr := endpoint.address()

	var turnConn net.PacketConn
	switch endpoint.Transport {
	case turnTransportUDP:
		dialer := externalDialer(net.Dialer{Timeout: 6 * time.Second})
		raw, err := dialer.DialContext(ctx, "udp", turnAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("TURN UDP подключение %s: %w", turnAddr, err)
		}
		c := raw.(*net.UDPConn)
		_ = c.SetReadBuffer(socketBufSize)
		_ = c.SetWriteBuffer(socketBufSize)
		turnConn = &connectedUDPConn{c}
	case turnTransportTCP:
		dialCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		dialer := externalDialer(net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second})
		rawConn, err := dialer.DialContext(dialCtx, "tcp", turnAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("TURN TCP подключение %s: %w", turnAddr, err)
		}
		var conn net.Conn = rawConn
		if splitTCPFirstWrite {
			conn = &splitFirstWriteConn{Conn: rawConn, splitAt: 6, delay: 20 * time.Millisecond}
		}
		turnConn = turn.NewSTUNConn(conn)
	case turnTransportTLS:
		dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		dialer := &tls.Dialer{
			NetDialer: externalDialer(net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}),
			Config:    turnTLSConfig(endpoint, frontSNI),
		}
		conn, err := dialer.DialContext(dialCtx, "tcp", turnAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("TURN TLS подключение %s: %w", turnAddr, err)
		}
		turnConn = turn.NewSTUNConn(conn)
	default:
		return nil, nil, fmt.Errorf("неподдерживаемый TURN transport: %s", endpoint.Transport)
	}

	stop := context.AfterFunc(ctx, func() { _ = turnConn.Close() })
	defer stop()
	return allocateTURNOnConn(endpoint, peer, creds, turnConn)
}

func allocateTURNOnConn(
	endpoint turnEndpoint,
	peer *net.UDPAddr,
	creds *Credentials,
	turnConn net.PacketConn,
) (*turn.Client, net.PacketConn, error) {
	deletion := &turnDeletionTransport{PacketConn: turnConn, ack: make(chan struct{})}
	turnConn = deletion
	owned := false
	defer func() {
		if !owned {
			_ = turnConn.Close()
		}
	}()
	turnAddr := endpoint.address()

	// RequestedAddressFamily
	var addrFamily turn.RequestedAddressFamily
	if peer.IP.To4() != nil {
		addrFamily = turn.RequestedAddressFamilyIPv4
	} else {
		addrFamily = turn.RequestedAddressFamilyIPv6
	}

	tc, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr:         turnAddr,
		TURNServerAddr:         turnAddr,
		Conn:                   turnConn,
		Username:               creds.User,
		Password:               creds.Pass,
		RequestedAddressFamily: addrFamily,
		LoggerFactory:          &NullLoggerFactory{},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("TURN %s клиент %s: %w", endpoint.label(), turnAddr, err)
	}

	if err = tc.Listen(); err != nil {
		tc.Close()
		return nil, nil, fmt.Errorf("TURN %s Listen %s: %w", endpoint.label(), turnAddr, err)
	}

	relay, err := tc.Allocate()
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "Quota") || strings.Contains(errStr, "486") {
			tc.Close()
			return nil, nil, fmt.Errorf("TURN квота: %w", err)
		}
		tc.Close()
		return nil, nil, fmt.Errorf("TURN %s Allocate %s: %w", endpoint.label(), turnAddr, err)
	}

	owned = true
	return tc, &ownedTURNAllocation{PacketConn: relay, transport: turnConn, closeClient: tc.Close, deletion: deletion}, nil
}

func openTURNAllocationOverMasque(
	ctx context.Context,
	endpoint turnEndpoint,
	peer *net.UDPAddr,
	creds *Credentials,
	manager *warpMasqueManager,
	protocol warpMasqueProtocol,
) (*turn.Client, net.PacketConn, error) {
	if endpoint.Transport == turnTransportUDP {
		return nil, nil, errors.New("TURN/UDP нельзя передать через TCP-поток CONNECT-IP")
	}

	rawConn, err := manager.dialProtocol(ctx, endpoint.address(), protocol)
	if err != nil {
		return nil, nil, fmt.Errorf("MASQUE %s к %s: %w", protocol, endpoint.address(), err)
	}
	var conn net.Conn = rawConn
	if endpoint.Transport == turnTransportTLS {
		tlsConn := tls.Client(rawConn, turnTLSConfig(endpoint, ""))
		handshakeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		err = tlsConn.HandshakeContext(handshakeCtx)
		cancel()
		if err != nil {
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("TURN TLS внутри MASQUE %s к %s: %w", protocol, endpoint.address(), err)
		}
		conn = tlsConn
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return allocateTURNOnConn(endpoint, peer, creds, turn.NewSTUNConn(conn))
}

func isCredentialTURNError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "turn allocate auth") ||
		strings.Contains(text, "unauthorized") ||
		strings.Contains(text, "authentication") ||
		strings.Contains(text, "error 401") ||
		strings.Contains(text, "invalid credential") ||
		strings.Contains(text, "stale nonce") ||
		strings.Contains(text, "allocation mismatch") ||
		strings.Contains(text, "attribute not found")
}

func isTURNCapacityError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "turn квота") ||
		strings.Contains(text, "error 508") ||
		strings.Contains(text, "quota")
}

func turnCandidateStages(candidates []turnEndpoint, useMasque bool) (direct, masque, finalUDP []turnEndpoint) {
	if !useMasque {
		return candidates, nil, nil
	}
	for _, candidate := range candidates {
		if candidate.Transport == turnTransportUDP {
			finalUDP = append(finalUDP, candidate)
			continue
		}
		direct = append(direct, candidate)
		masque = append(masque, candidate)
	}
	return direct, masque, finalUDP
}

func RunSession(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	requireConfig bool,
	onConfigDelivered func(),
	sessionID int,
	creds *Credentials,
	deviceID, password, deviceInfo, transportSession string,
	stats *Stats,
	preferTURNStream bool,
	turnCandidateRetry int,
	onTURNAllocated func(),
) (delivered bool, sessionErr error) {
	configDelivered := false
	if len(tp.WrapKey) != proto.WrapKeyLen {
		return false, fmt.Errorf("FATAL_AUTH: отсутствует WRAP-ключ")
	}

	if len(creds.TurnURLs) == 0 {
		return false, fmt.Errorf("нет TURN URL в учетных данных")
	}
	candidates := sessionTURNCandidatesForAttempt(
		creds.TurnURLs,
		sessionID,
		turnCandidateRetry,
		tp,
		preferTURNStream,
	)
	if len(candidates) == 0 {
		return false, fmt.Errorf("нет пригодных TURN URL в учетных данных")
	}
	var autoLease *connectionLease
	var startupTimer *time.Timer
	if tp.Auto != nil {
		outerCtx := ctx
		var acquireErr error
		autoLease, acquireErr = tp.Auto.acquire(ctx, connectionPaths(candidates, tp, tp.NoUDP))
		if acquireErr != nil {
			return false, acquireErr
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
		// Includes Allocate, relay handshake and authenticated registration.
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
	directCandidates, masqueCandidates, finalUDPCandidates := turnCandidateStages(candidates, tp.Masque != nil)

	var tc *turn.Client
	var relay net.PacketConn
	var selectedEndpoint turnEndpoint
	var selectedMasqueProtocol warpMasqueProtocol
	var lastTURNErr error
	var err error
	if autoLease != nil {
		p := autoLease.path
		if p.masque != "" {
			tc, relay, err = openTURNAllocationOverMasque(ctx, p.endpoint, peer, creds, tp.Masque, p.masque)
		} else {
			tc, relay, err = openTURNAllocation(ctx, p.endpoint, peer, creds, sessionID, p.front, true)
		}
		if err != nil {
			return false, err
		}
		selectedEndpoint, selectedMasqueProtocol = p.endpoint, p.masque
	} else {
		for idx, candidate := range directCandidates {
			if !preferTURNStream && idx == 0 {
				log.Printf("[СЕССИЯ #%d] TURN %s (%s)", sessionID, candidate.label(), candidate.address())
			} else if !preferTURNStream {
				log.Printf("[СЕССИЯ #%d] [TURN] Резервный путь %s (%s) после ошибки: %v", sessionID, candidate.label(), candidate.address(), lastTURNErr)
			} else if idx == 0 {
				log.Printf("[СЕССИЯ #%d] [TURN] Путь %s (%s), %s", sessionID, candidate.label(), candidate.address(), turnPathSNI(candidate, tp.TLSFrontSNI, preferTURNStream))
			} else {
				log.Printf("[СЕССИЯ #%d] [TURN] Резервный путь %s (%s), %s, после ошибки: %v", sessionID, candidate.label(), candidate.address(), turnPathSNI(candidate, tp.TLSFrontSNI, preferTURNStream), lastTURNErr)
			}

			tc, relay, err = openTURNAllocation(ctx, candidate, peer, creds, sessionID, tp.TLSFrontSNI, preferTURNStream)
			if err == nil {
				selectedEndpoint = candidate
				break
			}
			lastTURNErr = err
			if isCredentialTURNError(err) {
				return false, err
			}
		}
		if relay == nil && tp.Masque != nil {
			log.Printf("[СЕССИЯ #%d] [MASQUE] Прямые TCP/TLS-пути не сработали; пробуем резерв MASQUE: %v", sessionID, lastTURNErr)
		masqueProtocols:
			for _, protocol := range tp.Masque.protocolOrder() {
				if tp.NoUDP && protocol == warpMasqueHTTP3 {
					continue
				}
				for _, candidate := range masqueCandidates {
					log.Printf("[СЕССИЯ #%d] [MASQUE] Пробуем TURN %s (%s) внутри CONNECT-IP %s", sessionID, candidate.label(), candidate.address(), protocol)
					tc, relay, err = openTURNAllocationOverMasque(ctx, candidate, peer, creds, tp.Masque, protocol)
					if err == nil {
						selectedEndpoint = candidate
						selectedMasqueProtocol = protocol
						tp.Masque.markPreferred(protocol)
						break masqueProtocols
					}
					lastTURNErr = err
					log.Printf("[СЕССИЯ #%d] [MASQUE] %s через %s не сработал: %v", sessionID, candidate.label(), protocol, err)
					if isCredentialTURNError(err) {
						return false, err
					}
				}
			}
		}
		if relay == nil && tp.Masque != nil {
			for _, candidate := range finalUDPCandidates {
				log.Printf("[СЕССИЯ #%d] [TURN] Последний резерв после MASQUE: %s (%s), после ошибки: %v", sessionID, candidate.label(), candidate.address(), lastTURNErr)
				tc, relay, err = openTURNAllocation(ctx, candidate, peer, creds, sessionID, tp.TLSFrontSNI, preferTURNStream)
				if err == nil {
					selectedEndpoint = candidate
					break
				}
				lastTURNErr = err
				if isCredentialTURNError(err) {
					return false, err
				}
			}
		}
	}
	if relay == nil && lastTURNErr == nil {
		return false, fmt.Errorf("нет разрешённых путей подключения")
	}
	if lastTURNErr != nil && relay == nil {
		return false, lastTURNErr
	}
	defer relay.Close()

	if onTURNAllocated != nil {
		onTURNAllocated()
	}

	if selectedMasqueProtocol != "" {
		log.Printf("[СЕССИЯ #%d] Relay: %s через TURN %s внутри MASQUE %s ✓", sessionID, relay.LocalAddr(), selectedEndpoint.label(), selectedMasqueProtocol)
	} else {
		log.Printf("[СЕССИЯ #%d] Relay: %s через TURN %s", sessionID, relay.LocalAddr(), selectedEndpoint.label())
	}
	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	// Keepalive goroutine (TURN binding request)
	var sessionWg sync.WaitGroup
	sessionWg.Add(1)
	go func() {
		defer sessionWg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				tc.SendBindingRequest()
			}
		}
	}()

	stopRelay := context.AfterFunc(sessCtx, func() {
		_ = relay.SetDeadline(time.Now())
	})
	defer stopRelay()
	defer func() {
		sessCancel()
		_ = relay.Close()
		sessionWg.Wait()
	}()

	obfsCfg := proto.NewObfsConfig()
	obfsWrite := proto.NewObfsState()

	trafficStatusSupported := false
	var configResponseGeneration uint64
	{ // Every worker must authenticate its device before joining the relay.
		if autoLease != nil {
			autoLease.setStage("registration")
		}
		conf, confErr := RequestConfig(
			sessCtx,
			relay,
			peer,
			tp.WrapKey,
			obfsCfg,
			obfsWrite,
			localPort,
			deviceID,
			password,
			deviceInfo,
			transportSession,
			proto.Worker{Slot: uint32(sessionID), Attempt: d.workerAttempt.Add(1)},
		)
		if confErr != nil {
			if _, limited := workerPolicyLimit(confErr); limited {
				return false, confErr
			}
			errStr := confErr.Error()
			if strings.Contains(errStr, "FATAL_AUTH") || strings.Contains(errStr, "WRAP_AUTH_TIMEOUT") {
				return false, confErr
			}
			return false, fmt.Errorf("регистрация нового подключения: %w", confErr)
		}
		if conf == "" {
			return false, fmt.Errorf("сервер ещё не выдал конфигурацию")
		}
		configResponseGeneration = d.wakeGeneration.Load()
		trafficStatusSupported = supportsTrafficStatus(conf)
		if autoLease != nil {
			if !startupTimer.Stop() || ctx.Err() != nil {
				return false, context.DeadlineExceeded
			}
			if !autoLease.accept() {
				return false, context.Canceled
			}
			if selectedMasqueProtocol != "" {
				tp.Masque.markPreferred(selectedMasqueProtocol)
			}
		}
		observePlatformServerConfig(d, conf)
		log.Printf("[HEALTH] сервер ответил на запрос конфигурации")
		if getConfig && configCh != nil {
			select {
			case configCh <- conf:
				configDelivered = true
				log.Printf("[ВОРКЕР #%d] Конфиг получен", sessionID)
			default:
				configDelivered = true
				log.Printf("[ВОРКЕР #%d] Конфиг уже был доставлен другим воркером", sessionID)
			}
			if onConfigDelivered != nil {
				onConfigDelivered()
			}
		}
	}

	stats.ActiveConnections.Add(1)
	globalActiveConnections.Add(1)
	defer func() {
		stats.ActiveConnections.Add(-1)
		globalActiveConnections.Add(-1)
	}()

	log.Printf("[ВОРКЕР #%d] [READY] Туннель готов к работе ✓", sessionID)

	// Регистрация в диспетчере
	confirmedPath := connectionPath{endpoint: selectedEndpoint, masque: selectedMasqueProtocol}.kind()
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
	var wakeReauthentication atomic.Bool
	var measuredPackets <-chan timedDatagram
	if transportMetricsEnabled {
		slot.queue = newTransportQueue(workerSendBuf)
		measuredPackets = slot.queue.items
		go slot.queue.run(sessCtx, "client_uplink", experimentStandard)
	}
	d.Register(slot)
	d.acknowledgeWorkerWake(slot, configResponseGeneration)
	defer d.Unregister(slot)

	var lastServerRxAt atomic.Int64
	lastServerRxAt.Store(time.Now().UnixNano())
	policyLimitCh := make(chan int, 1)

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
		_ = relay.SetWriteDeadline(time.Now().Add(timeout))
		_, err = relay.WriteTo(wire, peer)
		_ = relay.SetWriteDeadline(time.Time{})
		return err
	}
	writeData := func(wgPacket []byte, timeout time.Duration) error {
		relayWriteMu.Lock()
		defer relayWriteMu.Unlock()
		wire, err := proto.MaskData(wireWriteBuf[:0], tp.WrapKey, wgPacket, obfsCfg, obfsWrite)
		if err != nil {
			return err
		}
		wireWriteBuf = wire[:0]
		_ = relay.SetWriteDeadline(time.Now().Add(timeout))
		_, err = relay.WriteTo(wire, peer)
		_ = relay.SetWriteDeadline(time.Time{})
		return err
	}

	var proxyWg sync.WaitGroup
	proxyWg.Add(5) // writer + reader + keepalive + wake probe + health monitor
	if trafficStatusSupported {
		proxyWg.Add(1)
		go func() {
			defer proxyWg.Done()
			ticker := time.NewTicker(trafficStatusPollInterval)
			defer ticker.Stop()
			for {
				if request := d.trafficStatus.request(time.Now()); request != "" {
					if err := writeControl([]byte(request), 5*time.Second); err != nil {
						sessCancel()
						return
					}
				}
				select {
				case <-sessCtx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}

	writeKeepalive := func(_ time.Time) bool {
		return writeControl([]byte{proto.KeepaliveByte}, 5*time.Second) == nil
	}

	// Keepalive: prevents TURN allocation timeout and server idle disconnect
	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		if !writeKeepalive(time.Now()) {
			return
		}
		t := time.NewTicker(keepaliveInterval)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case now := <-t.C:
				if !writeKeepalive(now) {
					return
				}
			}
		}
	}()

	// Probe each existing worker independently on wake.
	go func() {
		defer proxyWg.Done()
		runWorkerWakeProbeLoop(
			sessCtx,
			slot,
			writeKeepalive,
			workerWakeProbeTimeout,
			workerWakeProbeRetryInterval,
			func(_ uint64) {
				if slot.KeepaliveReplySeen.Load() {
					log.Printf("[ВОРКЕР #%d] [HEALTH] канал не ответил на проверки после пробуждения, переподключаем только этот воркер", sessionID)
				} else {
					wakeReauthentication.Store(true)
					log.Printf("[ВОРКЕР #%d] [WAKE_RECHECK] Ответ keepalive не подтверждён; проверяем этот канал новым запросом конфигурации", sessionID)
				}
				sessCancel()
			},
		)
	}()

	// Health monitor: UDP can fail silently, so expect keepalive pongs or user traffic responses.
	go func() {
		defer proxyWg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		lastHealthCheckAt := time.Now()
		var schedulerResumeGraceUntil time.Time
		for {
			select {
			case <-sessCtx.Done():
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
					sessCancel()
					return
				}
				if stalledFor, stalled := d.claimStalledUserTraffic(now, unansweredUserTrafficTimeout); stalled {
					log.Printf("[ВОРКЕР #%d] [HEALTH] отправлен пользовательский трафик, но ответа сервера нет %.0f сек, перезапуск воркера", sessionID, stalledFor.Seconds())
					sessCancel()
					return
				}
			}
		}
	}()

	// Writer: dispatcher → RTP obfs → TURN relay
	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		for {
			var pkt []byte
			select {
			case <-sessCtx.Done():
				return
			case queued := <-measuredPackets:
				slot.queue.noteDequeue(queued)
				pkt = queued.data
			case p, ok := <-slot.SendCh:
				if !ok {
					return
				}
				pkt = p
			}
			userTraffic := d.isUserPacket(pkt)
			if d.trafficStatus.blocksPacket(pkt) {
				putPktBuf(pkt)
				continue
			}
			writeStarted := time.Now()
			writeErr := writeData(pkt, sessionReadTimeout)
			if slot.queue != nil {
				slot.queue.noteWrite(writeStarted, len(pkt), writeErr)
			}
			putPktBuf(pkt)
			if writeErr != nil {
				log.Printf("[ВОРКЕР #%d] Ошибка Writer: %v", sessionID, writeErr)
				return
			}
			if userTraffic {
				d.noteUserTrafficSent(time.Now())
			}
		}
	}()

	// Reader: TURN relay → RTP obfs → dispatcher
	go func() {
		defer proxyWg.Done()
		defer sessCancel()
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
		for {
			_ = relay.SetReadDeadline(time.Now().Add(sessionReadTimeout))
			n, _, readErr := relay.ReadFrom(wireBuf)
			if readErr != nil {
				if sessCtx.Err() != nil {
					return
				}
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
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
				m, openErr := proto.OpenControl(tp.WrapKey, raw, pkt)
				if openErr != nil {
					putPktBuf(pkt)
					continue
				}
				lastServerRxAt.Store(time.Now().UnixNano())
				if trafficStatusSupported && d.handleTrafficStatus(pkt[:m]) {
					putPktBuf(pkt)
					continue
				}
				if _, policyErr := parseConfigResponse(string(pkt[:m])); policyErr != nil {
					if maxWorkers, limited := workerPolicyLimit(policyErr); limited {
						select {
						case policyLimitCh <- maxWorkers:
						default:
						}
						putPktBuf(pkt)
						return
					}
				}
				if m == 1 && pkt[0] == proto.KeepaliveByte {
					noteKeepalivePong()
				}
				putPktBuf(pkt)
				continue
			}

			m, unmaskErr := proto.UnmaskData(tp.WrapKey, raw, pkt)
			if unmaskErr != nil || !proto.IsWireGuardPacket(pkt[:m]) {
				putPktBuf(pkt)
				continue
			}
			lastServerRxAt.Store(time.Now().UnixNano())
			if slot.queue != nil {
				slot.queue.received.Add(uint64(m))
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
			case <-sessCtx.Done():
				putPktBuf(pkt)
				return
			}
		}
	}()

	proxyWg.Wait()
	sessCancel()
	sessionWg.Wait()
	log.Printf("[СЕССИЯ #%d] Завершена", sessionID)
	select {
	case maxWorkers := <-policyLimitCh:
		return configDelivered, &workerPolicyLimitError{maxWorkers: maxWorkers}
	default:
	}
	if wakeReauthentication.Load() {
		return configDelivered, errWorkerWakeReauthentication
	}
	return configDelivered, nil
}
