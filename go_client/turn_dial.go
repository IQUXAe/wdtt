package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/pion/turn/v5"
)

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

func dialTURNTransportConn(
	ctx context.Context,
	endpoint turnEndpoint,
	frontSNI string,
	splitTCPFirstWrite bool,
) (net.PacketConn, batchWriteController, error) {
	turnAddr := endpoint.address()
	switch endpoint.Transport {
	case turnTransportUDP:
		raw, err := (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, "udp", turnAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("TURN UDP подключение %s: %w", turnAddr, err)
		}
		c := raw.(*net.UDPConn)
		_ = c.SetReadBuffer(socketBufSize)
		_ = c.SetWriteBuffer(socketBufSize)
		uc := newConnectedUDPConn(c)
		return uc, uc, nil
	case turnTransportTCP:
		dialCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		rawConn, err := (&net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}).DialContext(dialCtx, "tcp", turnAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("TURN TCP подключение %s: %w", turnAddr, err)
		}
		var conn net.Conn = rawConn
		if splitTCPFirstWrite {
			conn = &splitFirstWriteConn{Conn: rawConn, splitAt: 6, delay: 20 * time.Millisecond}
		}
		return turn.NewSTUNConn(conn), nil, nil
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
		return turn.NewSTUNConn(conn), nil, nil
	default:
		return nil, nil, fmt.Errorf("неподдерживаемый TURN transport: %s", endpoint.Transport)
	}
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
	turnConn, batcher, err := dialTURNTransportConn(ctx, endpoint, frontSNI, splitTCPFirstWrite)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = turnConn.Close() })
	defer stop()
	tc, relay, err := allocateTURNOnConn(endpoint, peer, creds, turnConn)
	if err != nil {
		return nil, nil, err
	}
	if batcher != nil {
		relay = &batchControlPacketConn{PacketConn: relay, batcher: batcher}
	}
	return tc, relay, nil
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
