// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-FileCopyrightText: 2026 The WDTT Plus contributors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/transport/v4/deadline"
	"github.com/pion/transport/v4/packetio"
)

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

func (c *opportunisticUDPConn) WriteOwnedTo(payload []byte, _ net.Addr) (int, error) {
	select {
	case <-c.doneCh:
		c.listener.writer.putBuf(payload)
		return 0, net.ErrClosed
	case <-c.writeDeadline.Done():
		c.listener.writer.putBuf(payload)
		return 0, context.DeadlineExceeded
	default:
	}
	return c.listener.writer.writeOwned(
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
