package main

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
	"github.com/pion/logging"
	"golang.org/x/net/ipv4"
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

const (
	turnUDPReadBatchSize  = 32
	turnUDPWriteBatchSize = 32
)

type batchWriteController interface {
	StartWriteBatch()
	FlushWriteBatch() error
}

type fastTURNConn interface {
	batchWriteController
	BoundChannel() uint16
	WriteChannelData(wire []byte, channel uint16) error
	SetFastRXHandler(fn func([]byte))
}

type batchControlPacketConn struct {
	net.PacketConn
	fast fastTURNConn
}

func (c *batchControlPacketConn) StartWriteBatch()               { c.fast.StartWriteBatch() }
func (c *batchControlPacketConn) FlushWriteBatch() error         { return c.fast.FlushWriteBatch() }
func (c *batchControlPacketConn) BoundChannel() uint16           { return c.fast.BoundChannel() }
func (c *batchControlPacketConn) SetFastRXHandler(fn func([]byte)) { c.fast.SetFastRXHandler(fn) }
func (c *batchControlPacketConn) WriteChannelData(wire []byte, channel uint16) error {
	return c.fast.WriteChannelData(wire, channel)
}

// connectedUDPConn adapts a connected UDP socket to net.PacketConn with
// recvmmsg/sendmmsg batching and direct TURN ChannelData TX/RX fast-path.
type connectedUDPConn struct {
	*net.UDPConn
	batch        *ipv4.PacketConn
	groEnabled   bool
	messages     []ipv4.Message
	pendingStart int
	pendingCount int
	pendingErr   error
	batchMu      sync.Mutex
	batchActive  bool
	writeQueued  int
	writeMsgs    []ipv4.Message
	writeBufs    [][]byte
	gsoBuf       []byte
	gsoOOB       []byte
	gsoDisabled  atomic.Bool
	boundChannel atomic.Uint32
	fastRX       atomic.Pointer[func([]byte)]
	closed       atomic.Bool
}

func newConnectedUDPConn(c *net.UDPConn) *connectedUDPConn {
	conn := &connectedUDPConn{UDPConn: c}
	if batch := proto.NewIPv4BatchConn(c); batch != nil {
		conn.batch = batch
		conn.groEnabled = proto.EnableUDPGRO(c)
		rxBufSize := proto.DefaultPacketBufSize
		if conn.groEnabled {
			rxBufSize = proto.UDPGROReceiveBufSize
		}
		conn.messages = make([]ipv4.Message, turnUDPReadBatchSize)
		for i := range conn.messages {
			conn.messages[i].Buffers = [][]byte{make([]byte, rxBufSize)}
			if conn.groEnabled {
				conn.messages[i].OOB = make([]byte, proto.UDPGROOOBSize)
			}
		}
		capWrites := turnUDPWriteBatchSize + 4
		conn.writeMsgs = make([]ipv4.Message, capWrites)
		conn.writeBufs = make([][]byte, capWrites)
		for i := range conn.writeMsgs {
			buf := make([]byte, proto.DefaultPacketBufSize)
			conn.writeBufs[i] = buf
			conn.writeMsgs[i].Buffers = conn.writeBufs[i : i+1]
		}
		conn.gsoBuf = make([]byte, proto.MaxUDPGSOBytes)
		conn.gsoOOB = make([]byte, proto.UDPGROOOBSize)
	}
	return conn
}

func (c *connectedUDPConn) Close() error {
	c.closed.Store(true)
	return c.UDPConn.Close()
}

func (c *connectedUDPConn) BoundChannel() uint16 {
	return uint16(c.boundChannel.Load())
}

func (c *connectedUDPConn) SetFastRXHandler(fn func([]byte)) {
	if fn == nil {
		c.fastRX.Store(nil)
		return
	}
	c.fastRX.Store(&fn)
}

func (c *connectedUDPConn) noteOutboundChannelData(p []byte) {
	if len(p) < 4 || p[0]&0xC0 != 0x40 {
		return
	}
	n := int(binary.BigEndian.Uint16(p[2:4]))
	if n+4 != len(p) {
		return
	}
	ch := binary.BigEndian.Uint16(p[:2])
	if ch >= 0x4000 && ch <= 0x7FFF {
		c.boundChannel.Store(uint32(ch))
	}
}

// WriteChannelData stamps the 4-byte ChannelData header into wire[0:4] and
// sends zero-copy via the active batch (wire must stay valid until FlushWriteBatch).
func (c *connectedUDPConn) WriteChannelData(wire []byte, channel uint16) error {
	if len(wire) <= proto.HeadroomBytes || channel == 0 {
		return io.ErrShortBuffer
	}
	binary.BigEndian.PutUint16(wire[0:2], channel)
	binary.BigEndian.PutUint16(wire[2:4], uint16(len(wire)-proto.HeadroomBytes))
	if c.batch != nil {
		c.batchMu.Lock()
		if c.batchActive && c.writeQueued < len(c.writeMsgs) {
			idx := c.writeQueued
			c.writeMsgs[idx].Buffers[0] = wire
			c.writeQueued++
			c.batchMu.Unlock()
			return nil
		}
		c.batchMu.Unlock()
	}
	_, err := c.UDPConn.Write(wire)
	return err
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
	var err error
	if count == 1 {
		_, err = c.UDPConn.Write(c.writeMsgs[0].Buffers[0])
	} else {
		err = proto.SendBatchWithGSO(c.UDPConn, c.writeMsgs[:count], c.gsoBuf, c.gsoOOB, &c.gsoDisabled, func(rem []ipv4.Message) error {
			_, _, _, bErr := proto.WriteIPv4Batch(c.batch, rem)
			return bErr
		})
	}
	for i := 0; i < count; i++ {
		c.writeMsgs[i].Buffers[0] = c.writeBufs[i]
	}
	c.batchMu.Unlock()
	return err
}

func (c *connectedUDPConn) Write(p []byte) (int, error) {
	c.noteOutboundChannelData(p)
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

func (c *connectedUDPConn) dispatchFastRXBatch(n int) {
	handlerPtr := c.fastRX.Load()
	ch := uint16(c.boundChannel.Load())
	if handlerPtr == nil || ch == 0 {
		return
	}
	handler := *handlerPtr
	for i := 0; i < n; i++ {
		msg := &c.messages[i]
		if msg.N < proto.HeadroomBytes {
			continue
		}
		var oob []byte
		if msg.NN > 0 && msg.NN <= len(msg.OOB) {
			oob = msg.OOB[:msg.NN]
		}
		allHandled := true
		proto.DispatchUDPGROPayload(msg.Buffers[0][:msg.N], oob, func(seg []byte) {
			if len(seg) < proto.HeadroomBytes || binary.BigEndian.Uint16(seg[0:2]) != ch {
				allHandled = false
				return
			}
			payloadLen := int(binary.BigEndian.Uint16(seg[2:4]))
			if payloadLen == 0 || proto.HeadroomBytes+payloadLen > len(seg) {
				allHandled = false
				return
			}
			handler(seg[proto.HeadroomBytes : proto.HeadroomBytes+payloadLen])
		})
		if allHandled {
			msg.N = 0
		}
		msg.NN = 0
	}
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
		if n > 0 {
			c.dispatchFastRXBatch(n)
		}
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
