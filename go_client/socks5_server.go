package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	socksVersion5         = 0x05
	socksAuthNone         = 0x00
	socksAuthPassword     = 0x02
	socksAuthUnavailable  = 0xff
	socksCommandConnect   = 0x01
	socksCommandUDP       = 0x03
	socksAddressIPv4      = 0x01
	socksAddressDomain    = 0x03
	socksAddressIPv6      = 0x04
	socksReplyOK          = 0x00
	socksReplyFailure     = 0x01
	socksReplyNotAllowed  = 0x02
	socksReplyUnreachable = 0x04
	socksReplyUnsupported = 0x07
	socksMaxUDPDatagram   = 64 * 1024
	socksMaxUDPFlows      = 64
	socksHandshakeTimeout = 15 * time.Second
	socksUDPFlowIdle      = 2 * time.Minute
	socksUDPIdleTimeout   = 5 * time.Minute
	socksUDPReadTick      = time.Second
)

type socks5Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	LookupContextHost(ctx context.Context, host string) ([]string, error)
}

type netstackSocksDialer struct{ network *netstack.Net }

func (dialer netstackSocksDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dialer.network.DialContext(ctx, network, address)
}

func (dialer netstackSocksDialer) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	return dialer.network.LookupContextHost(ctx, host)
}

type socks5Server struct {
	dialer      socks5Dialer
	access      proxyAccessPolicy
	authEnabled bool
	username    string
	password    string
	udpEnabled  bool
}

type proxyAccessPolicy struct {
	listenIP      netip.Addr
	allowedPrefix netip.Prefix
}

type socksRequest struct {
	command byte
	host    string
	port    uint16
}

func validateSocksListenAddress(value string) (string, error) {
	address, _, err := validateProxyListenAddress(value, "", false)
	return address, err
}

func validateProxyListenAddress(value, allowedCIDR string, authEnabled bool) (string, proxyAccessPolicy, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", proxyAccessPolicy{}, fmt.Errorf("адрес прокси: %w", err)
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
		return "", proxyAccessPolicy{}, fmt.Errorf("прокси требует конкретный IPv4-адрес")
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil || port < 1 || port > 65535 {
		return "", proxyAccessPolicy{}, fmt.Errorf("порт прокси вне диапазона 1..65535")
	}
	policy := proxyAccessPolicy{listenIP: address}
	if address.IsLoopback() {
		if strings.TrimSpace(allowedCIDR) != "" {
			return "", proxyAccessPolicy{}, fmt.Errorf("для loopback нельзя задавать внешнюю подсеть")
		}
		return net.JoinHostPort(address.String(), fmt.Sprint(port)), policy, nil
	}
	if !address.IsPrivate() {
		return "", proxyAccessPolicy{}, fmt.Errorf("доступ разрешён только на loopback или частном IPv4-адресе")
	}
	if !authEnabled {
		return "", proxyAccessPolicy{}, fmt.Errorf("для доступа из локальной сети обязательна аутентификация")
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(allowedCIDR))
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 24 || prefix.Bits() > 30 {
		return "", proxyAccessPolicy{}, fmt.Errorf("некорректная разрешённая локальная подсеть")
	}
	prefix = prefix.Masked()
	if !prefix.Contains(address) {
		return "", proxyAccessPolicy{}, fmt.Errorf("адрес прокси не принадлежит разрешённой подсети")
	}
	policy.allowedPrefix = prefix
	return net.JoinHostPort(address.String(), fmt.Sprint(port)), policy, nil
}

func (server *socks5Server) serveClient(ctx context.Context, client net.Conn) error {
	if !server.access.allows(client.RemoteAddr()) {
		return fmt.Errorf("SOCKS5-клиент вне разрешённой подсети")
	}
	if err := client.SetDeadline(time.Now().Add(socksHandshakeTimeout)); err != nil {
		return err
	}
	reader := bufio.NewReader(client)
	if err := server.negotiateAuthentication(reader, client); err != nil {
		return err
	}
	request, err := readSocksRequest(reader)
	if err != nil {
		_ = writeSocksReply(client, socksReplyFailure, nil)
		return err
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		return err
	}
	switch request.command {
	case socksCommandConnect:
		return server.serveConnect(ctx, client, request)
	case socksCommandUDP:
		if !server.udpEnabled {
			_ = writeSocksReply(client, socksReplyNotAllowed, nil)
			return fmt.Errorf("UDP ASSOCIATE отключён")
		}
		return server.serveUDPAssociation(ctx, client, request)
	default:
		_ = writeSocksReply(client, socksReplyUnsupported, nil)
		return fmt.Errorf("SOCKS5-команда %d не поддерживается", request.command)
	}
}

func (policy proxyAccessPolicy) allows(remote net.Addr) bool {
	if !policy.listenIP.IsValid() {
		return true
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.Is4() {
		return false
	}
	if policy.listenIP.IsLoopback() {
		return address.IsLoopback()
	}
	return policy.allowedPrefix.IsValid() && policy.allowedPrefix.Contains(address)
}

func (server *socks5Server) negotiateAuthentication(reader *bufio.Reader, client io.Writer) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return err
	}
	if header[0] != socksVersion5 || header[1] == 0 {
		return fmt.Errorf("некорректное SOCKS5-приветствие")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return err
	}
	wanted := byte(socksAuthNone)
	if server.authEnabled {
		wanted = socksAuthPassword
	}
	found := false
	for _, method := range methods {
		if method == wanted {
			found = true
			break
		}
	}
	if !found {
		_, _ = client.Write([]byte{socksVersion5, socksAuthUnavailable})
		return fmt.Errorf("клиент не предложил требуемый метод аутентификации")
	}
	if _, err := client.Write([]byte{socksVersion5, wanted}); err != nil {
		return err
	}
	if wanted == socksAuthPassword {
		return server.authenticatePassword(reader, client)
	}
	return nil
}

func (server *socks5Server) authenticatePassword(reader *bufio.Reader, client io.Writer) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return err
	}
	if header[0] != 0x01 || header[1] == 0 {
		return fmt.Errorf("некорректный запрос логина SOCKS5")
	}
	username := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, username); err != nil {
		return err
	}
	length, err := reader.ReadByte()
	if err != nil || length == 0 {
		return fmt.Errorf("некорректный пароль SOCKS5")
	}
	password := make([]byte, int(length))
	if _, err := io.ReadFull(reader, password); err != nil {
		return err
	}
	validUsername := subtle.ConstantTimeCompare(username, []byte(server.username))
	validPassword := subtle.ConstantTimeCompare(password, []byte(server.password))
	status := byte(0x00)
	if validUsername&validPassword != 1 {
		status = 0x01
	}
	_, _ = client.Write([]byte{0x01, status})
	if status != 0 {
		return fmt.Errorf("неверный логин или пароль SOCKS5")
	}
	return nil
}

func readSocksRequest(reader io.Reader) (socksRequest, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return socksRequest{}, err
	}
	if header[0] != socksVersion5 || header[2] != 0 {
		return socksRequest{}, fmt.Errorf("некорректный SOCKS5-запрос")
	}
	host, err := readSocksHost(reader, header[3])
	if err != nil {
		return socksRequest{}, err
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBytes); err != nil {
		return socksRequest{}, err
	}
	return socksRequest{command: header[1], host: host, port: binary.BigEndian.Uint16(portBytes[:])}, nil
}

func readSocksHost(reader io.Reader, addressType byte) (string, error) {
	switch addressType {
	case socksAddressIPv4:
		value := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(reader, value); err != nil {
			return "", err
		}
		return net.IP(value).String(), nil
	case socksAddressDomain:
		var size [1]byte
		if _, err := io.ReadFull(reader, size[:]); err != nil {
			return "", err
		}
		if size[0] == 0 {
			return "", fmt.Errorf("пустое доменное имя")
		}
		value := make([]byte, int(size[0]))
		if _, err := io.ReadFull(reader, value); err != nil {
			return "", err
		}
		return string(value), nil
	case socksAddressIPv6:
		return "", fmt.Errorf("IPv6 пока отсутствует в профиле WDTT")
	default:
		return "", fmt.Errorf("неизвестный тип SOCKS5-адреса %d", addressType)
	}
}

func (server *socks5Server) resolveIPv4(ctx context.Context, host string, port uint16) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() {
			return "", fmt.Errorf("IPv6 пока отсутствует в профиле WDTT")
		}
		return net.JoinHostPort(ip.String(), fmt.Sprint(port)), nil
	}
	addresses, err := server.dialer.LookupContextHost(ctx, host)
	if err != nil {
		return "", err
	}
	for _, value := range addresses {
		if ip, err := netip.ParseAddr(value); err == nil && ip.Is4() {
			return net.JoinHostPort(ip.String(), fmt.Sprint(port)), nil
		}
	}
	return "", fmt.Errorf("у %s нет IPv4-адреса", host)
}

func (server *socks5Server) serveConnect(ctx context.Context, client net.Conn, request socksRequest) error {
	target, err := server.resolveIPv4(ctx, request.host, request.port)
	if err != nil {
		_ = writeSocksReply(client, socksReplyUnreachable, nil)
		return err
	}
	upstream, err := server.dialer.DialContext(ctx, "tcp4", target)
	if err != nil {
		_ = writeSocksReply(client, socksReplyUnreachable, nil)
		return err
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stopUpstream()
	if err := writeSocksReply(client, socksReplyOK, upstream.LocalAddr()); err != nil {
		return err
	}
	return relayBidirectional(client, upstream)
}

func relayBidirectional(left, right net.Conn) error {
	errorsCh := make(chan error, 2)
	copySide := func(destination, source net.Conn) {
		_, err := io.Copy(destination, source)
		if closer, ok := destination.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
		errorsCh <- err
	}
	go copySide(left, right)
	go copySide(right, left)
	first := <-errorsCh
	second := <-errorsCh
	if first != nil && !errors.Is(first, net.ErrClosed) {
		return first
	}
	return second
}

func writeSocksReply(writer io.Writer, reply byte, address net.Addr) error {
	ip := net.IPv4zero
	port := 0
	if address != nil {
		host, portText, err := net.SplitHostPort(address.String())
		if err == nil {
			if parsed := net.ParseIP(host).To4(); parsed != nil {
				ip = parsed
			}
			port, _ = net.LookupPort("tcp", portText)
		}
	}
	response := []byte{socksVersion5, reply, 0, socksAddressIPv4, ip[0], ip[1], ip[2], ip[3], 0, 0}
	binary.BigEndian.PutUint16(response[8:10], uint16(port))
	_, err := writer.Write(response)
	return err
}
