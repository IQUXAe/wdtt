package main

import (
	"context"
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

const (
	streamInitialWindow = 256 * 1024
	streamReadChunk     = 1280
	udpFlowIdleTimeout  = 60 * time.Second
)

type tcpStream struct {
	id         uint32
	pinnedSlot uint16
	writeMu    sync.Mutex
	conn       net.Conn
	pending    [][]byte
	txSeq      atomic.Uint32
	sendCredit atomic.Int64
	creditCh   chan struct{}
	closed     atomic.Bool
}

type udpStream struct {
	id         uint32
	pinnedSlot uint16
	conn       *net.UDPConn
	target     netip.AddrPort
	lastUsed   atomic.Int64
}

type streamManager struct {
	ctx    context.Context
	cancel context.CancelFunc
	relay  *cakeRelay

	mu      sync.Mutex
	tcp     map[uint32]*tcpStream
	udp     map[uint32]*udpStream
	closed  bool
	dialCtx func(ctx context.Context, network, address string) (net.Conn, error)
}

func newStreamManager(parent context.Context, relay *cakeRelay) *streamManager {
	ctx, cancel := context.WithCancel(parent)
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	mgr := &streamManager{
		ctx:     ctx,
		cancel:  cancel,
		relay:   relay,
		tcp:     make(map[uint32]*tcpStream),
		udp:     make(map[uint32]*udpStream),
		dialCtx: dialer.DialContext,
	}
	go mgr.reapIdleUDP()
	return mgr
}

func (m *streamManager) close() {
	m.cancel()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	for _, s := range m.tcp {
		s.closed.Store(true)
		s.writeMu.Lock()
		if s.conn != nil {
			_ = s.conn.Close()
		}
		s.writeMu.Unlock()
	}
	for _, u := range m.udp {
		_ = u.conn.Close()
	}
	m.tcp = nil
	m.udp = nil
	m.mu.Unlock()
}

func (m *streamManager) handleFrame(slot uint16, frameType uint8, flowID uint32, payload []byte) {
	switch frameType {
	case proto.FrameL4Open:
		m.handleOpen(slot, flowID, payload)
	case proto.FrameL4Data:
		m.handleData(flowID, payload)
	case proto.FrameL4Window:
		m.handleWindow(flowID, payload)
	case proto.FrameL4Close:
		m.closeTCP(flowID)
	case proto.FrameL4UDP:
		m.handleUDP(slot, flowID, payload)
	}
}

func (m *streamManager) handleOpen(slot uint16, streamID uint32, payload []byte) {
	netProto, target, _, err := proto.DecodeL4Open(payload)
	if err != nil || netProto != 6 || !target.IsValid() {
		m.relay.dispatchL4Control(slot, streamID, proto.FrameL4Close, []byte{1})
		return
	}
	s := &tcpStream{
		id:         streamID,
		pinnedSlot: slot,
		creditCh:   make(chan struct{}, 1),
	}
	s.sendCredit.Store(streamInitialWindow)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	if prev := m.tcp[streamID]; prev != nil {
		prev.closed.Store(true)
		prev.writeMu.Lock()
		if prev.conn != nil {
			_ = prev.conn.Close()
		}
		prev.writeMu.Unlock()
	}
	m.tcp[streamID] = s
	m.mu.Unlock()
	go m.dialAndServeTCP(s, target)
}

func (m *streamManager) dialAndServeTCP(s *tcpStream, target netip.AddrPort) {
	conn, err := m.dialCtx(m.ctx, "tcp4", target.String())
	if err != nil {
		m.closeTCP(s.id)
		m.relay.dispatchL4Control(s.pinnedSlot, s.id, proto.FrameL4Close, []byte{2})
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	s.writeMu.Lock()
	if s.closed.Load() || m.ctx.Err() != nil {
		s.writeMu.Unlock()
		_ = conn.Close()
		return
	}
	s.conn = conn
	pending := s.pending
	s.pending = nil
	for _, chunk := range pending {
		if _, wErr := conn.Write(chunk); wErr != nil {
			s.writeMu.Unlock()
			m.closeTCP(s.id)
			m.relay.dispatchL4Control(s.pinnedSlot, s.id, proto.FrameL4Close, []byte{1})
			return
		}
	}
	s.writeMu.Unlock()

	var win [4]byte
	binary.BigEndian.PutUint32(win[:], streamInitialWindow)
	m.relay.dispatchL4Control(s.pinnedSlot, s.id, proto.FrameL4Window, win[:])
	m.readTCPToClient(s)
}

func (m *streamManager) readTCPToClient(s *tcpStream) {
	defer m.closeTCP(s.id)
	buf := make([]byte, streamReadChunk)
	for !s.closed.Load() && m.ctx.Err() == nil {
		for s.sendCredit.Load() <= 0 {
			select {
			case <-s.creditCh:
			case <-m.ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
				if s.closed.Load() {
					return
				}
			}
		}
		n, err := s.conn.Read(buf)
		if n > 0 {
			s.sendCredit.Add(-int64(n))
			seq := s.txSeq.Add(1) - 1
			m.relay.dispatchL4SeqData(s.pinnedSlot, s.id, seq, buf[:n])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				m.relay.dispatchL4Control(s.pinnedSlot, s.id, proto.FrameL4Close, []byte{0})
			} else {
				m.relay.dispatchL4Control(s.pinnedSlot, s.id, proto.FrameL4Close, []byte{1})
			}
			return
		}
	}
}

func (m *streamManager) handleData(streamID uint32, payload []byte) {
	if len(payload) <= 4 {
		return
	}
	m.mu.Lock()
	s := m.tcp[streamID]
	m.mu.Unlock()
	if s == nil || s.closed.Load() {
		return
	}
	data := payload[4:]
	s.writeMu.Lock()
	if s.closed.Load() {
		s.writeMu.Unlock()
		return
	}
	if s.conn == nil {
		s.pending = append(s.pending, append([]byte(nil), data...))
		s.writeMu.Unlock()
		return
	}
	_, err := s.conn.Write(data)
	s.writeMu.Unlock()
	if err != nil {
		m.closeTCP(streamID)
		m.relay.dispatchL4Control(s.pinnedSlot, streamID, proto.FrameL4Close, []byte{1})
		return
	}
	var ack [4]byte
	binary.BigEndian.PutUint32(ack[:], uint32(len(data)))
	m.relay.dispatchL4Control(s.pinnedSlot, streamID, proto.FrameL4Window, ack[:])
}

func (m *streamManager) handleWindow(streamID uint32, payload []byte) {
	if len(payload) != 4 {
		return
	}
	delta := int64(binary.BigEndian.Uint32(payload))
	m.mu.Lock()
	s := m.tcp[streamID]
	m.mu.Unlock()
	if s != nil {
		s.sendCredit.Add(delta)
		select {
		case s.creditCh <- struct{}{}:
		default:
		}
	}
}

func (m *streamManager) closeTCP(streamID uint32) {
	m.mu.Lock()
	s := m.tcp[streamID]
	if s != nil {
		delete(m.tcp, streamID)
	}
	m.mu.Unlock()
	if s != nil && s.closed.CompareAndSwap(false, true) {
		s.writeMu.Lock()
		if s.conn != nil {
			_ = s.conn.Close()
		}
		s.pending = nil
		s.writeMu.Unlock()
		select {
		case s.creditCh <- struct{}{}:
		default:
		}
	}
}

func (m *streamManager) handleUDP(slot uint16, streamID uint32, payload []byte) {
	_, target, datagram, err := proto.DecodeL4Open(payload)
	if err != nil || len(datagram) == 0 || !target.IsValid() {
		return
	}
	m.mu.Lock()
	u := m.udp[streamID]
	if u == nil && !m.closed {
		raddr := net.UDPAddrFromAddrPort(target)
		conn, dialErr := net.DialUDP("udp4", nil, raddr)
		if dialErr == nil {
			u = &udpStream{id: streamID, pinnedSlot: slot, conn: conn, target: target}
			u.lastUsed.Store(time.Now().UnixNano())
			m.udp[streamID] = u
			go m.readUDPResponses(u)
		}
	}
	m.mu.Unlock()
	if u != nil {
		u.lastUsed.Store(time.Now().UnixNano())
		_, _ = u.conn.Write(datagram)
	}
}

func (m *streamManager) readUDPResponses(u *udpStream) {
	buf := make([]byte, 2048)
	hdr := proto.EncodeL4Open(nil, 17, u.target)
	for m.ctx.Err() == nil {
		n, err := u.conn.Read(buf)
		if err != nil {
			return
		}
		u.lastUsed.Store(time.Now().UnixNano())
		packet := make([]byte, len(hdr)+n)
		copy(packet, hdr)
		copy(packet[len(hdr):], buf[:n])
		m.relay.dispatchL4Control(u.pinnedSlot, u.id, proto.FrameL4UDP, packet)
	}
}

func (m *streamManager) reapIdleUDP() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-t.C:
			cutoff := now.Add(-udpFlowIdleTimeout).UnixNano()
			m.mu.Lock()
			for id, u := range m.udp {
				if u.lastUsed.Load() < cutoff {
					delete(m.udp, id)
					_ = u.conn.Close()
				}
			}
			m.mu.Unlock()
		}
	}
}
