package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
)

const (
	clientStreamInitialWindow = 256 * 1024
	clientStreamWindowAckStep = 32 * 1024
	clientStreamChunkSize     = 1280
	clientStreamDialTimeout   = 12 * time.Second
)

type streamSendFunc func(frameType uint8, flowID uint32, payload []byte) bool

type clientStreamManager struct {
	ctx       context.Context
	dnsServer string
	sendFrame streamSendFunc
	resolver  *net.Resolver

	nextID atomic.Uint32
	mu     sync.Mutex
	tcp    map[uint32]*cakeTCPConn
	udp    map[uint32]*cakeUDPConn
	closed bool
}

func newClientStreamManager(ctx context.Context, dnsServer string, sendFn streamSendFunc) *clientStreamManager {
	if dnsServer == "" {
		dnsServer = proto.DefaultDNS
	}
	m := &clientStreamManager{
		ctx:       ctx,
		dnsServer: dnsServer,
		sendFrame: sendFn,
		tcp:       make(map[uint32]*cakeTCPConn),
		udp:       make(map[uint32]*cakeUDPConn),
	}
	dnsAddr := net.JoinHostPort(dnsServer, "53")
	m.resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, _ string, _ string) (net.Conn, error) {
			return m.DialContext(dialCtx, "udp4", dnsAddr)
		},
	}
	return m
}

func (m *clientStreamManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	tcps := make([]*cakeTCPConn, 0, len(m.tcp))
	for _, s := range m.tcp {
		tcps = append(tcps, s)
	}
	udps := make([]*cakeUDPConn, 0, len(m.udp))
	for _, u := range m.udp {
		udps = append(udps, u)
	}
	m.tcp = nil
	m.udp = nil
	m.mu.Unlock()

	for _, s := range tcps {
		s.abortRemote(errors.New("cake stream manager closed"))
	}
	for _, u := range udps {
		_ = u.Close()
	}
}

func (m *clientStreamManager) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []string{addr.String()}, nil
	}
	return m.resolver.LookupHost(ctx, host)
}

func (m *clientStreamManager) resolveTargetAddrPort(ctx context.Context, address string) (netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("invalid target port %q", portText)
	}
	ip, parseErr := netip.ParseAddr(host)
	if parseErr != nil {
		ips, lErr := m.LookupContextHost(ctx, host)
		if lErr != nil || len(ips) == 0 {
			return netip.AddrPort{}, fmt.Errorf("resolve %s: %v", host, lErr)
		}
		for _, candidate := range ips {
			if parsed, pErr := netip.ParseAddr(candidate); pErr == nil && parsed.Is4() {
				ip = parsed
				break
			}
		}
		if !ip.IsValid() {
			ip, _ = netip.ParseAddr(ips[0])
		}
	}
	if !ip.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("invalid target IP for %q", host)
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
}

func (m *clientStreamManager) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	target, err := m.resolveTargetAddrPort(ctx, address)
	if err != nil {
		return nil, err
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return m.dialTCP(ctx, target)
	case "udp", "udp4", "udp6":
		return m.dialUDP(target)
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
}

func (m *clientStreamManager) dialTCP(ctx context.Context, target netip.AddrPort) (*cakeTCPConn, error) {
	id := m.nextID.Add(1)
	if id == 0 {
		id = m.nextID.Add(1)
	}
	conn := newCakeTCPConn(m, id, target)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, net.ErrClosed
	}
	m.tcp[id] = conn
	m.mu.Unlock()

	openPayload := proto.EncodeL4Open(nil, 6, target)
	if !m.sendFrame(proto.FrameL4Open, id, openPayload) {
		m.removeTCP(id)
		return nil, errors.New("cake: no active workers to open stream")
	}

	dialCtx, cancel := context.WithTimeout(ctx, clientStreamDialTimeout)
	defer cancel()
	select {
	case <-conn.readyCh:
		if conn.dialErr != nil {
			m.removeTCP(id)
			return nil, conn.dialErr
		}
		return conn, nil
	case <-dialCtx.Done():
		_ = conn.Close()
		return nil, dialCtx.Err()
	case <-m.ctx.Done():
		_ = conn.Close()
		return nil, m.ctx.Err()
	}
}

func (m *clientStreamManager) dialUDP(target netip.AddrPort) (*cakeUDPConn, error) {
	id := m.nextID.Add(1)
	if id == 0 {
		id = m.nextID.Add(1)
	}
	u := &cakeUDPConn{
		mgr:    m,
		id:     id,
		target: target,
		hdr:    proto.EncodeL4Open(nil, 17, target),
		rxCh:   make(chan []byte, 64),
		doneCh: make(chan struct{}),
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, net.ErrClosed
	}
	m.udp[id] = u
	m.mu.Unlock()
	return u, nil
}

func (m *clientStreamManager) removeTCP(id uint32) {
	m.mu.Lock()
	if m.tcp != nil {
		delete(m.tcp, id)
	}
	m.mu.Unlock()
}

func (m *clientStreamManager) removeUDP(id uint32) {
	m.mu.Lock()
	if m.udp != nil {
		delete(m.udp, id)
	}
	m.mu.Unlock()
}

func (m *clientStreamManager) handleFrame(frameType uint8, flowID uint32, payload []byte) {
	if frameType == proto.FrameL4UDP {
		_, _, datagram, err := proto.DecodeL4Open(payload)
		if err != nil || len(datagram) == 0 {
			return
		}
		m.mu.Lock()
		u := m.udp[flowID]
		m.mu.Unlock()
		if u != nil {
			u.deliver(datagram)
		}
		return
	}

	m.mu.Lock()
	s := m.tcp[flowID]
	m.mu.Unlock()
	if s == nil {
		return
	}
	switch frameType {
	case proto.FrameL4Window:
		if len(payload) == 4 {
			s.addSendCredit(int64(binary.BigEndian.Uint32(payload)))
		}
	case proto.FrameL4Data:
		if len(payload) > 4 {
			seq := binary.BigEndian.Uint32(payload[0:4])
			s.pushData(seq, payload[4:])
		}
	case proto.FrameL4Close:
		s.handleRemoteClose(payload)
	}
}
