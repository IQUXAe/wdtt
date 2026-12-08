package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

// NullLoggerFactory подавляет логи pion.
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

// connectedUDPConn adapts a connected UDP socket to net.PacketConn.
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
		dialer := &net.Dialer{Timeout: 6 * time.Second}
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
		dialer := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}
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
			NetDialer: &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second},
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
