// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-FileCopyrightText: 2026 The WDTT Plus contributors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/transport/v4/deadline"
	"github.com/pion/transport/v4/packetio"
	"golang.org/x/net/ipv4"
)

const (
	opportunisticUDPReceiveMTU            = 8192
	opportunisticUDPDefaultListenBacklog  = 128
	opportunisticUDPDefaultReadBatchSize  = 64
	opportunisticUDPDefaultWriteBatchSize = 64
	opportunisticUDPDefaultWriteQueueSize = 4096
)

var errOpportunisticUDPListenerClosed = errors.New("udp: listener closed")

type opportunisticUDPListenConfig struct {
	Backlog         int
	AcceptFilter    func([]byte) bool
	ReadBufferSize  int
	WriteBufferSize int
	ReadBatchSize   int
	WriteBatchSize  int
	WriteQueueSize  int
}

type udpBatchReader interface {
	ReadBatch([]ipv4.Message, int) (int, error)
}

type opportunisticUDPListener struct {
	packetConn *net.UDPConn
	batchRead  udpBatchReader
	writer     *opportunisticUDPWriter

	readBatchSize int
	acceptFilter  func([]byte) bool
	acceptCh      chan *opportunisticUDPConn
	doneCh        chan struct{}
	readDoneCh    chan struct{}

	mu        sync.RWMutex
	accepting bool
	conns     map[netip.AddrPort]*opportunisticUDPConn
	readErr   error
	closeErr  error

	closeOnce          sync.Once
	transportCloseOnce sync.Once
}

type opportunisticUDPConn struct {
	listener  *opportunisticUDPListener
	remote    net.Addr
	remoteKey netip.AddrPort
	buffer    *packetio.Buffer

	doneCh        chan struct{}
	closeOnce     sync.Once
	closed        atomic.Bool
	accepted      bool
	writeDeadline *deadline.Deadline
}

func udpAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if u, ok := addr.(*net.UDPAddr); ok && u != nil {
		ap := u.AddrPort()
		if !ap.IsValid() {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	if addr == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func listenOpportunisticUDP(
	network string,
	addr *net.UDPAddr,
	config opportunisticUDPListenConfig,
) (*opportunisticUDPListener, error) {
	if config.Backlog <= 0 {
		config.Backlog = opportunisticUDPDefaultListenBacklog
	}
	if config.ReadBatchSize <= 0 {
		config.ReadBatchSize = opportunisticUDPDefaultReadBatchSize
	}
	if config.WriteBatchSize <= 0 {
		config.WriteBatchSize = opportunisticUDPDefaultWriteBatchSize
	}
	if config.WriteQueueSize <= 0 {
		config.WriteQueueSize = opportunisticUDPDefaultWriteQueueSize
	}

	packetConn, err := net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = packetConn.Close()
		}
	}()

	if config.ReadBufferSize > 0 {
		_ = packetConn.SetReadBuffer(config.ReadBufferSize)
	}
	if config.WriteBufferSize > 0 {
		_ = packetConn.SetWriteBuffer(config.WriteBufferSize)
	}

	var batchIO *ipv4.PacketConn
	if runtime.GOOS == "linux" && network != "udp6" &&
		(addr == nil || addr.IP == nil || addr.IP.To4() != nil) {
		batchIO = ipv4.NewPacketConn(packetConn)
	}

	var batchReader udpBatchReader
	var batchWriter udpBatchWriter
	if batchIO != nil {
		batchReader = batchIO
		batchWriter = batchIO
	}
	writer := newOpportunisticUDPWriter(
		packetConn,
		batchWriter,
		config.WriteBatchSize,
		config.WriteQueueSize,
	)
	listener := &opportunisticUDPListener{
		packetConn:    packetConn,
		batchRead:     batchReader,
		writer:        writer,
		readBatchSize: config.ReadBatchSize,
		acceptFilter:  config.AcceptFilter,
		acceptCh:      make(chan *opportunisticUDPConn, config.Backlog),
		doneCh:        make(chan struct{}),
		readDoneCh:    make(chan struct{}),
		accepting:     true,
		conns:         make(map[netip.AddrPort]*opportunisticUDPConn),
	}
	go listener.readLoop()
	ok = true
	return listener, nil
}

func (l *opportunisticUDPListener) Accept() (net.PacketConn, net.Addr, error) {
	for {
		select {
		case conn := <-l.acceptCh:
			l.mu.Lock()
			if !l.accepting || conn.closed.Load() {
				if current := l.conns[conn.remoteKey]; current == conn {
					delete(l.conns, conn.remoteKey)
				}
				shouldClose := !l.accepting && len(l.conns) == 0
				l.mu.Unlock()
				_ = conn.closeLocal()
				if shouldClose {
					l.closeTransport()
				}
				if !l.isAccepting() {
					return nil, nil, errOpportunisticUDPListenerClosed
				}
				continue
			}
			conn.accepted = true
			l.mu.Unlock()
			return conn, conn.remote, nil

		case <-l.doneCh:
			return nil, nil, errOpportunisticUDPListenerClosed

		case <-l.readDoneCh:
			if err := l.readError(); err != nil {
				return nil, nil, err
			}
			return nil, nil, errOpportunisticUDPListenerClosed
		}
	}
}

func (l *opportunisticUDPListener) Close() error {
	if l == nil {
		return nil
	}
	var pending []*opportunisticUDPConn
	shouldClose := false
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.accepting = false
		close(l.doneCh)
		for key, conn := range l.conns {
			if !conn.accepted {
				delete(l.conns, key)
				pending = append(pending, conn)
			}
		}
		shouldClose = len(l.conns) == 0
		l.mu.Unlock()

		for _, conn := range pending {
			_ = conn.closeLocal()
		}
		if shouldClose {
			l.closeTransport()
		}
	})

	l.mu.Lock()
	err := l.closeErr
	l.mu.Unlock()
	return err
}

func (l *opportunisticUDPListener) Addr() net.Addr {
	if l == nil || l.packetConn == nil {
		return nil
	}
	return l.packetConn.LocalAddr()
}

func (l *opportunisticUDPListener) isAccepting() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.accepting
}

func (l *opportunisticUDPListener) readError() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.readErr
}

func (l *opportunisticUDPListener) closeTransport() {
	l.transportCloseOnce.Do(func() {
		err := l.packetConn.Close()
		l.writer.Close()
		<-l.readDoneCh
		if err != nil && !errors.Is(err, net.ErrClosed) {
			l.mu.Lock()
			l.closeErr = err
			l.mu.Unlock()
		}
	})
}

func (l *opportunisticUDPListener) readLoop() {
	defer close(l.readDoneCh)
	var err error
	if l.batchRead != nil && l.readBatchSize > 1 {
		err = l.readBatchLoop()
	} else {
		err = l.readLoopSingle()
	}
	if err == nil || errors.Is(err, net.ErrClosed) {
		return
	}
	l.mu.Lock()
	l.readErr = err
	l.mu.Unlock()
}

func (l *opportunisticUDPListener) readBatchLoop() error {
	messages := make([]ipv4.Message, l.readBatchSize)
	for i := range messages {
		messages[i].Buffers = [][]byte{make([]byte, opportunisticUDPReceiveMTU)}
	}
	for {
		n, err := l.batchRead.ReadBatch(messages, 0)
		for i := 0; i < n; i++ {
			message := &messages[i]
			if message.N > 0 && message.Addr != nil {
				l.dispatchMessage(message.Addr, message.Buffers[0][:message.N])
			}
			message.N = 0
		}
		if err != nil {
			return err
		}
	}
}

func (l *opportunisticUDPListener) readLoopSingle() error {
	buffer := make([]byte, opportunisticUDPReceiveMTU)
	for {
		n, remote, err := l.packetConn.ReadFrom(buffer)
		if err != nil {
			return err
		}
		l.dispatchMessage(remote, buffer[:n])
	}
}

func (l *opportunisticUDPListener) dispatchMessage(remote net.Addr, payload []byte) {
	conn, ok := l.connectionFor(remote, payload)
	if ok {
		_, _ = conn.buffer.Write(payload)
	}
}

func (l *opportunisticUDPListener) connectionFor(
	remote net.Addr,
	payload []byte,
) (*opportunisticUDPConn, bool) {
	key, valid := udpAddrPort(remote)
	if !valid {
		return nil, false
	}

	l.mu.RLock()
	conn, ok := l.conns[key]
	l.mu.RUnlock()
	if ok && !conn.closed.Load() {
		return conn, true
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if conn, ok := l.conns[key]; ok && !conn.closed.Load() {
		return conn, true
	}
	if !l.accepting {
		return nil, false
	}
	if l.acceptFilter != nil && !l.acceptFilter(payload) {
		return nil, false
	}

	conn = &opportunisticUDPConn{
		listener:      l,
		remote:        remote,
		remoteKey:     key,
		buffer:        packetio.NewBuffer(),
		doneCh:        make(chan struct{}),
		writeDeadline: deadline.New(),
	}
	select {
	case l.acceptCh <- conn:
		l.conns[key] = conn
		return conn, true
	default:
		_ = conn.closeLocal()
		return nil, false
	}
}

func (l *opportunisticUDPListener) removeConn(conn *opportunisticUDPConn) {
	l.mu.Lock()
	if current := l.conns[conn.remoteKey]; current == conn {
		delete(l.conns, conn.remoteKey)
	}
	shouldClose := !l.accepting && len(l.conns) == 0
	l.mu.Unlock()
	if shouldClose {
		l.closeTransport()
	}
}

func (c *opportunisticUDPConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	n, err := c.buffer.Read(payload)
	return n, c.remote, err
}

func (c *opportunisticUDPConn) WriteTo(payload []byte, _ net.Addr) (int, error) {
	select {
	case <-c.doneCh:
		return 0, net.ErrClosed
	case <-c.writeDeadline.Done():
		return 0, context.DeadlineExceeded
	default:
	}
	return c.listener.writer.writeTo(
		payload,
		c.remote,
		c.doneCh,
		c.writeDeadline.Done(),
	)
}

func (c *opportunisticUDPConn) Close() error {
	err := c.closeLocal()
	c.listener.removeConn(c)
	return err
}

func (c *opportunisticUDPConn) closeLocal() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.doneCh)
		err = c.buffer.Close()
	})
	return err
}

func (c *opportunisticUDPConn) LocalAddr() net.Addr {
	return c.listener.Addr()
}

func (c *opportunisticUDPConn) SetDeadline(value time.Time) error {
	c.writeDeadline.Set(value)
	return c.SetReadDeadline(value)
}

func (c *opportunisticUDPConn) SetReadDeadline(value time.Time) error {
	return c.buffer.SetReadDeadline(value)
}

func (c *opportunisticUDPConn) SetWriteDeadline(value time.Time) error {
	c.writeDeadline.Set(value)
	return nil
}
