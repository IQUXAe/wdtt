package main

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"golang.org/x/net/ipv4"
	"wdtt.local/proto"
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

// connectedUDPConn adapts a connected UDP socket to net.PacketConn and batches
// inbound reads via recvmmsg and outbound writes via sendmmsg on Linux/Android IPv4.
type connectedUDPConn struct {
	*net.UDPConn
	batch        *ipv4.PacketConn
	messages     []ipv4.Message
	pendingStart int
	pendingCount int
	pendingErr   error
	batchMu      sync.Mutex
	batchActive  bool
	writeQueued  int
	writeMsgs    []ipv4.Message
	writeBufs    [][]byte
	closed       atomic.Bool
}

const (
	turnUDPReadBatchSize  = 32
	turnUDPWriteBatchSize = 32
)

type batchWriteController interface {
	StartWriteBatch()
	FlushWriteBatch() error
}

type batchControlPacketConn struct {
	net.PacketConn
	batcher batchWriteController
}

func (c *batchControlPacketConn) StartWriteBatch()       { c.batcher.StartWriteBatch() }
func (c *batchControlPacketConn) FlushWriteBatch() error { return c.batcher.FlushWriteBatch() }

func newConnectedUDPConn(c *net.UDPConn) *connectedUDPConn {
	conn := &connectedUDPConn{UDPConn: c}
	if batch := proto.NewIPv4BatchConn(c); batch != nil {
		conn.batch = batch
		conn.messages = make([]ipv4.Message, turnUDPReadBatchSize)
		for i := range conn.messages {
			conn.messages[i].Buffers = [][]byte{make([]byte, proto.DefaultPacketBufSize)}
		}
		// Keep extra slots so concurrent STUN keepalives never bypass queued ChannelData.
		capWrites := turnUDPWriteBatchSize + 4
		conn.writeMsgs = make([]ipv4.Message, capWrites)
		conn.writeBufs = make([][]byte, capWrites)
		for i := range conn.writeMsgs {
			buf := make([]byte, proto.DefaultPacketBufSize)
			conn.writeBufs[i] = buf
			conn.writeMsgs[i].Buffers = conn.writeBufs[i : i+1]
		}
	}
	return conn
}

func (c *connectedUDPConn) Close() error {
	c.closed.Store(true)
	return c.UDPConn.Close()
}

func (c *connectedUDPConn) StartWriteBatch() {
	if c.batch == nil {
		return
	}
	c.batchMu.Lock()
	c.batchActive = true
	c.writeQueued = 0
	c.batchMu.Unlock()
}

func (c *connectedUDPConn) FlushWriteBatch() error {
	if c.batch == nil {
		return nil
	}
	c.batchMu.Lock()
	c.batchActive = false
	count := c.writeQueued
	c.writeQueued = 0
	if count == 0 {
		c.batchMu.Unlock()
		return nil
	}
	if count == 1 {
		payload := c.writeMsgs[0].Buffers[0]
		_, err := c.UDPConn.Write(payload)
		c.batchMu.Unlock()
		return err
	}
	_, _, _, err := proto.WriteIPv4Batch(c.batch, c.writeMsgs[:count])
	c.batchMu.Unlock()
	return err
}

func (c *connectedUDPConn) Write(p []byte) (int, error) {
	if c.batch != nil && len(p) <= proto.DefaultPacketBufSize {
		c.batchMu.Lock()
		if c.batchActive && c.writeQueued < len(c.writeMsgs) {
			idx := c.writeQueued
			copy(c.writeBufs[idx][:len(p)], p)
			c.writeMsgs[idx].Buffers[0] = c.writeBufs[idx][:len(p)]
			c.writeQueued++
			c.batchMu.Unlock()
			return len(p), nil
		}
		c.batchMu.Unlock()
	}
	return c.UDPConn.Write(p)
}

func (c *connectedUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.batch == nil {
		return c.UDPConn.ReadFrom(p)
	}
	for {
		if c.closed.Load() {
			return 0, nil, net.ErrClosed
		}
		if c.pendingStart < c.pendingCount {
			msg := &c.messages[c.pendingStart]
			c.pendingStart++
			if msg.N > 0 {
				n := copy(p, msg.Buffers[0][:msg.N])
				addr := msg.Addr
				if addr == nil {
					addr = c.UDPConn.RemoteAddr()
				}
				return n, addr, nil
			}
			continue
		}
		if c.pendingErr != nil {
			err := c.pendingErr
			c.pendingErr = nil
			return 0, nil, err
		}
		c.pendingStart = 0
		n, err := c.batch.ReadBatch(c.messages, 0)
		c.pendingCount = n
		c.pendingErr = err
		if n == 0 && err != nil {
			c.pendingErr = nil
			return 0, nil, err
		}
	}
}

func (c *connectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

// splitFirstWriteConn fragments the first STUN request so its magic cookie
// crosses TCP segment boundaries.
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

func writeFragmented(conn net.Conn, payload []byte, chunkSize int, delay time.Duration) (int, error) {
	total := 0
	for offset := 0; offset < len(payload); {
		end := min(offset+chunkSize, len(payload))
		written, err := writeFull(conn, payload[offset:end])
		total += written
		if err != nil {
			return total, err
		}
		offset = end
		if offset < len(payload) && delay > 0 {
			time.Sleep(delay)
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
