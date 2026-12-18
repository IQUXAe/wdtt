package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
)

type cakeTCPConn struct {
	mgr    *clientStreamManager
	id     uint32
	target netip.AddrPort

	readyOnce sync.Once
	readyCh   chan struct{}
	dialErr   error

	sendCredit atomic.Int64
	creditCh   chan struct{}
	txSeq      atomic.Uint32

	rxMu        sync.Mutex
	rxBuf       bytes.Buffer
	nextRxSeq   uint32
	ooo         map[uint32][]byte
	rxAcked     uint32
	rxEOF       bool
	rxErr       error
	rxNotify    chan struct{}
	readDeadln  atomic.Int64
	writeDeadln atomic.Int64
	closed      atomic.Bool
	closeWrite  atomic.Bool
}

func newCakeTCPConn(mgr *clientStreamManager, id uint32, target netip.AddrPort) *cakeTCPConn {
	return &cakeTCPConn{
		mgr:      mgr,
		id:       id,
		target:   target,
		readyCh:  make(chan struct{}),
		creditCh: make(chan struct{}, 1),
		ooo:      make(map[uint32][]byte),
		rxNotify: make(chan struct{}, 1),
	}
}

func (c *cakeTCPConn) signalReady(err error) {
	c.readyOnce.Do(func() {
		c.dialErr = err
		close(c.readyCh)
	})
}

func (c *cakeTCPConn) addSendCredit(delta int64) {
	c.signalReady(nil)
	if delta > 0 {
		c.sendCredit.Add(delta)
		select {
		case c.creditCh <- struct{}{}:
		default:
		}
	}
}

func (c *cakeTCPConn) pushData(seq uint32, data []byte) {
	c.signalReady(nil)
	c.rxMu.Lock()
	if !c.rxEOF && !c.closed.Load() {
		if seq == c.nextRxSeq {
			c.rxBuf.Write(data)
			c.nextRxSeq++
			for {
				queued, ok := c.ooo[c.nextRxSeq]
				if !ok {
					break
				}
				delete(c.ooo, c.nextRxSeq)
				c.rxBuf.Write(queued)
				c.nextRxSeq++
			}
		} else if seq > c.nextRxSeq && len(c.ooo) < 128 {
			if _, exists := c.ooo[seq]; !exists {
				c.ooo[seq] = append([]byte(nil), data...)
			}
		}
	}
	c.rxMu.Unlock()
	c.notifyRX()
}

func (c *cakeTCPConn) handleRemoteClose(payload []byte) {
	var err error
	if len(payload) > 0 && payload[0] != 0 {
		err = errors.New("connection refused or reset")
	}
	c.signalReady(err)
	c.abortRemote(err)
}

func (c *cakeTCPConn) abortRemote(err error) {
	c.rxMu.Lock()
	c.rxEOF = true
	if err != nil && c.rxErr == nil {
		c.rxErr = err
	}
	c.rxMu.Unlock()
	c.notifyRX()
	select {
	case c.creditCh <- struct{}{}:
	default:
	}
}

func (c *cakeTCPConn) notifyRX() {
	select {
	case c.rxNotify <- struct{}{}:
	default:
	}
}

func (c *cakeTCPConn) Read(p []byte) (int, error) {
	for {
		c.rxMu.Lock()
		if c.rxBuf.Len() > 0 {
			n, _ := c.rxBuf.Read(p)
			c.rxAcked += uint32(n)
			shouldAck := c.rxAcked >= clientStreamWindowAckStep || c.rxBuf.Len() == 0
			ack := c.rxAcked
			if shouldAck {
				c.rxAcked = 0
			}
			c.rxMu.Unlock()
			if shouldAck && ack > 0 && !c.closed.Load() {
				var win [4]byte
				binary.BigEndian.PutUint32(win[:], ack)
				c.mgr.sendFrame(proto.FrameL4Window, c.id, win[:])
			}
			return n, nil
		}
		if c.closed.Load() {
			c.rxMu.Unlock()
			return 0, net.ErrClosed
		}
		if c.rxEOF {
			err := c.rxErr
			c.rxMu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		c.rxMu.Unlock()

		if err := c.waitForDeadline(&c.readDeadln, c.rxNotify); err != nil {
			return 0, err
		}
	}
}

func (c *cakeTCPConn) waitForDeadline(dlAtomic *atomic.Int64, ch <-chan struct{}) error {
	dlNs := dlAtomic.Load()
	if dlNs == 0 {
		select {
		case <-ch:
			return nil
		case <-c.mgr.ctx.Done():
			return net.ErrClosed
		}
	}
	wait := time.Until(time.Unix(0, dlNs))
	if wait <= 0 {
		return osErrTimeout
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return osErrTimeout
	case <-c.mgr.ctx.Done():
		return net.ErrClosed
	}
}

func (c *cakeTCPConn) Write(p []byte) (int, error) {
	if c.closed.Load() || c.closeWrite.Load() {
		return 0, net.ErrClosed
	}
	total := 0
	for len(p) > 0 {
		for c.sendCredit.Load() <= 0 {
			if c.closed.Load() || c.rxEOF {
				return total, net.ErrClosed
			}
			if err := c.waitForDeadline(&c.writeDeadln, c.creditCh); err != nil {
				return total, err
			}
		}
		chunk := min(len(p), clientStreamChunkSize)
		c.sendCredit.Add(-int64(chunk))
		seq := c.txSeq.Add(1) - 1
		frame := make([]byte, 4+chunk)
		binary.BigEndian.PutUint32(frame[0:4], seq)
		copy(frame[4:], p[:chunk])
		if !c.mgr.sendFrame(proto.FrameL4Data, c.id, frame) {
			return total, io.ErrClosedPipe
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}

func (c *cakeTCPConn) CloseWrite() error {
	if c.closeWrite.CompareAndSwap(false, true) && !c.closed.Load() {
		c.mgr.sendFrame(proto.FrameL4Close, c.id, []byte{0})
	}
	return nil
}

func (c *cakeTCPConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.mgr.sendFrame(proto.FrameL4Close, c.id, []byte{0})
		c.mgr.removeTCP(c.id)
		c.abortRemote(net.ErrClosed)
	}
	return nil
}

func (c *cakeTCPConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(10, 66, 66, 2)} }
func (c *cakeTCPConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.target) }
func (c *cakeTCPConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *cakeTCPConn) SetReadDeadline(t time.Time) error {
	setAtomicDeadline(&c.readDeadln, t)
	c.notifyRX()
	return nil
}
func (c *cakeTCPConn) SetWriteDeadline(t time.Time) error {
	setAtomicDeadline(&c.writeDeadln, t)
	select {
	case c.creditCh <- struct{}{}:
	default:
	}
	return nil
}

type cakeUDPConn struct {
	mgr        *clientStreamManager
	id         uint32
	target     netip.AddrPort
	hdr        []byte
	rxCh       chan []byte
	doneCh     chan struct{}
	closed     atomic.Bool
	readDeadln atomic.Int64
}

func (u *cakeUDPConn) deliver(datagram []byte) {
	if u.closed.Load() {
		return
	}
	cp := append([]byte(nil), datagram...)
	select {
	case u.rxCh <- cp:
	default:
	}
}

func (u *cakeUDPConn) Read(p []byte) (int, error) {
	dlNs := u.readDeadln.Load()
	var timeout <-chan time.Time
	if dlNs > 0 {
		wait := time.Until(time.Unix(0, dlNs))
		if wait <= 0 {
			return 0, osErrTimeout
		}
		t := time.NewTimer(wait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case data := <-u.rxCh:
		return copy(p, data), nil
	case <-timeout:
		return 0, osErrTimeout
	case <-u.doneCh:
		return 0, net.ErrClosed
	case <-u.mgr.ctx.Done():
		return 0, net.ErrClosed
	}
}

func (u *cakeUDPConn) Write(p []byte) (int, error) {
	if u.closed.Load() {
		return 0, net.ErrClosed
	}
	pkt := make([]byte, len(u.hdr)+len(p))
	copy(pkt, u.hdr)
	copy(pkt[len(u.hdr):], p)
	if !u.mgr.sendFrame(proto.FrameL4UDP, u.id, pkt) {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func (u *cakeUDPConn) Close() error {
	if u.closed.CompareAndSwap(false, true) {
		close(u.doneCh)
		u.mgr.removeUDP(u.id)
	}
	return nil
}

func (u *cakeUDPConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(10, 66, 66, 2)} }
func (u *cakeUDPConn) RemoteAddr() net.Addr             { return net.UDPAddrFromAddrPort(u.target) }
func (u *cakeUDPConn) SetDeadline(t time.Time) error     { return u.SetReadDeadline(t) }
func (u *cakeUDPConn) SetReadDeadline(t time.Time) error { setAtomicDeadline(&u.readDeadln, t); return nil }
func (u *cakeUDPConn) SetWriteDeadline(time.Time) error  { return nil }

func setAtomicDeadline(target *atomic.Int64, t time.Time) {
	if t.IsZero() {
		target.Store(0)
	} else {
		target.Store(t.UnixNano())
	}
}

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

var osErrTimeout error = timeoutNetError{}
