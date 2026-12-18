package main

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
)

const readDeadlineRefreshInterval = 15 * time.Second

type ownedPacketWriter interface {
	WriteOwnedTo([]byte, net.Addr) (int, error)
}

type authorizedPeer struct {
	pub  [proto.X25519KeyLen]byte
	addr [4]byte
}

type peerRegistry struct {
	mu    sync.RWMutex
	peers map[[proto.X25519KeyLen]byte]authorizedPeer
}

func newPeerRegistry(cfg *ServerConfig) *peerRegistry {
	reg := &peerRegistry{peers: make(map[[proto.X25519KeyLen]byte]authorizedPeer)}
	reg.update(cfg.Peers)
	return reg
}

func (r *peerRegistry) update(peers []PeerConfig) map[[proto.X25519KeyLen]byte]struct{} {
	next := make(map[[proto.X25519KeyLen]byte]authorizedPeer, len(peers))
	allowed := make(map[[proto.X25519KeyLen]byte]struct{}, len(peers))
	for _, p := range peers {
		pubRaw, err := proto.ValidateX25519Key(p.PublicKey)
		if err != nil || len(pubRaw) != proto.X25519KeyLen {
			continue
		}
		addr, ok := parsePeerIPv4(p.Address)
		if !ok {
			continue
		}
		var key [proto.X25519KeyLen]byte
		copy(key[:], pubRaw)
		next[key] = authorizedPeer{pub: key, addr: addr}
		allowed[key] = struct{}{}
	}
	r.mu.Lock()
	r.peers = next
	r.mu.Unlock()
	return allowed
}

func (r *peerRegistry) lookup(pub [proto.X25519KeyLen]byte) (authorizedPeer, bool) {
	r.mu.RLock()
	peer, ok := r.peers[pub]
	r.mu.RUnlock()
	return peer, ok
}

type serverSessionSender struct {
	conn      net.PacketConn
	owned     ownedPacketWriter
	remote    net.Addr
	obfsKey   []byte
	ctrlCfg   *proto.ControlConfig
	cipher    *proto.WorkerCipher
	mu        sync.Mutex
	buf       []byte
}

func newServerSessionSender(conn net.PacketConn, remote net.Addr, obfsKey []byte, wc *proto.WorkerCipher) *serverSessionSender {
	owned, _ := conn.(ownedPacketWriter)
	return &serverSessionSender{
		conn:    conn,
		owned:   owned,
		remote:  remote,
		obfsKey: obfsKey,
		ctrlCfg: proto.NewControlConfig(),
		cipher:  wc,
		buf:     make([]byte, 0, proto.DefaultPacketBufSize),
	}
}

func (s *serverSessionSender) sendControl(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, err := proto.SealControl(s.buf[:0], s.obfsKey, payload, s.ctrlCfg)
	if err != nil {
		return err
	}
	s.buf = wire[:0]
	if err := s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, err = s.conn.WriteTo(wire, s.remote)
	_ = s.conn.SetWriteDeadline(time.Time{})
	return err
}

func (s *serverSessionSender) sendFrame(frame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owned != nil {
		buf := proto.GetPacketBuf(proto.DefaultPacketBufSize)
		wire, err := proto.SealDataInto(buf[:0], 0, s.cipher, frame)
		if err != nil {
			proto.PutPacketBuf(buf)
			return err
		}
		if cap(wire) <= proto.MaxPoolPacketBufSize {
			_, err = s.owned.WriteOwnedTo(wire, s.remote)
			return err
		}
		_, err = s.conn.WriteTo(wire, s.remote)
		return err
	}
	wire, err := proto.SealDataInto(s.buf[:0], 0, s.cipher, frame)
	if err != nil {
		return err
	}
	s.buf = wire[:0]
	_, err = s.conn.WriteTo(wire, s.remote)
	return err
}

func authenticateInitialHello(clientConn net.PacketConn, obfsKey []byte) ([]byte, proto.ClientHello, bool) {
	wireBuf := proto.GetPacketBuf(proto.DefaultPacketBufSize)
	plainBuf := proto.GetPacketBuf(proto.DefaultPacketBufSize)
	defer proto.PutPacketBuf(wireBuf)
	defer proto.PutPacketBuf(plainBuf)

	if err := clientConn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return nil, proto.ClientHello{}, false
	}
	n, _, err := clientConn.ReadFrom(wireBuf)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, proto.ClientHello{}, false
	}
	raw := wireBuf[:n]
	if !proto.IsControlPacket(raw) {
		return nil, proto.ClientHello{}, false
	}
	plain, err := proto.OpenControl(obfsKey, raw, plainBuf)
	if err != nil {
		return nil, proto.ClientHello{}, false
	}
	hello, ok := proto.ParseClientHello(plain)
	if !ok {
		return nil, proto.ClientHello{}, false
	}
	return append([]byte(nil), plain...), hello, true
}

func handleConn(
	ctx context.Context,
	clientConn net.PacketConn,
	remoteAddr net.Addr,
	tun tunDevice,
	peers *peerRegistry,
	serverPriv, obfsKey []byte,
) {
	atomic.AddInt64(&totalConns, 1)

	initialHello, hello, ok := authenticateInitialHello(clientConn, obfsKey)
	if !ok {
		return
	}
	peer, ok := peers.lookup(hello.ClientPub)
	if !ok {
		return
	}
	relay, attachment, err := acquireCakeRelay(ctx, tun, hello.SessionID, peer.pub, peer.addr, hello.WorkerSlot, hello.WorkerAttempt, clientConn)
	if err != nil {
		return
	}
	defer relay.release(attachment)

	keys, err := proto.VerifyAndDeriveServerSession(hello, serverPriv, relay.sEphPriv[:], obfsKey, peer.pub[:])
	if err != nil {
		return
	}
	wc, err := proto.NewWorkerCipher(keys, hello.WorkerSlot, false)
	if err != nil {
		return
	}
	attachment.cipher = wc
	okReply, err := proto.FormatServerHelloOK(keys.Cipher, relay.sEphPub[:])
	if err != nil {
		return
	}

	sender := newServerSessionSender(clientConn, remoteAddr, obfsKey, wc)
	if err := sender.sendControl(okReply); err != nil {
		return
	}

	atomic.AddInt32(&activeConns, 1)
	defer atomic.AddInt32(&activeConns, -1)

	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	if attachment.queue != nil {
		go attachment.queue.Run(pctx, "server_downlink", "standard")
	}
	stopDeadline := context.AfterFunc(pctx, func() { _ = clientConn.SetDeadline(time.Now()) })
	defer stopDeadline()

	var wg sync.WaitGroup
	wg.Add(2)
	go relayClientToEngine(pctx, pcancel, &wg, clientConn, sender, okReply, initialHello, obfsKey, relay, attachment)
	go relayEngineToClient(pctx, pcancel, &wg, sender, attachment)
	wg.Wait()
}

func handleServerControlRetransmit(sender *serverSessionSender, ctrl, initialHello, okReply []byte, hello proto.ClientHello) bool {
	if bytes.Equal(ctrl, initialHello) {
		return sender.sendControl(okReply) == nil
	}
	if reHello, ok := proto.ParseClientHello(ctrl); ok {
		if reHello.SessionID != hello.SessionID || reHello.WorkerSlot != hello.WorkerSlot || reHello.WorkerAttempt > hello.WorkerAttempt {
			return false
		}
	}
	return true
}

func processIncomingFrame(
	relay *cakeRelay,
	att *cakeAttachment,
	frameType uint8,
	flowID uint32,
	payload []byte,
	nowNs int64,
) {
	switch frameType {
	case proto.FrameL3IP:
		relay.flowPins.Pin(flowID, att.slot, nowNs)
		relay.writeTUN(payload)
	case proto.FrameL4Open, proto.FrameL4Data, proto.FrameL4Window, proto.FrameL4Close, proto.FrameL4UDP:
		if relay.streams != nil {
			relay.streams.handleFrame(att.slot, frameType, flowID, payload)
		}
	case proto.FrameTelemetry:
		if tier, loss, _, rttMs, q, ok := proto.DecodeTelemetry(payload); ok {
			att.tier.Store(uint32(tier))
			att.lossPm.Store(uint32(loss))
			att.queueHint.Store(uint32(q))
			if rttMs > 0 {
				att.rttNs.Store(proto.SmoothRTTNs(att.rttNs.Load(), int64(rttMs)*int64(time.Millisecond)))
			}
		}
	case proto.FramePing:
		if txNs, _, ok := proto.DecodePingPong(payload); ok {
			rxLoss, _ := att.loss.Snapshot()
			pong := proto.EncodePingPong(txNs, rxLoss)
			att.offerFrame(proto.FramePong, 0, pong[:])
		}
	}
}

func relayClientToEngine(
	pctx context.Context,
	pcancel context.CancelFunc,
	wg *sync.WaitGroup,
	clientConn net.PacketConn,
	sender *serverSessionSender,
	okReply, initialHello, obfsKey []byte,
	relay *cakeRelay,
	att *cakeAttachment,
) {
	defer wg.Done()
	defer pcancel()
	wireBuf := proto.GetPacketBuf(proto.DefaultPacketBufSize)
	plainBuf := proto.GetPacketBuf(proto.DefaultPacketBufSize)
	defer proto.PutPacketBuf(wireBuf)
	defer proto.PutPacketBuf(plainBuf)

	origHello, _ := proto.ParseClientHello(initialHello)
	var lastDeadline time.Time
	for pctx.Err() == nil {
		if now := time.Now(); lastDeadline.IsZero() || now.Sub(lastDeadline) >= readDeadlineRefreshInterval {
			_ = clientConn.SetReadDeadline(now.Add(clientIdleTimeout))
			lastDeadline = now
		}
		nn, _, err := clientConn.ReadFrom(wireBuf)
		if err != nil {
			return
		}
		raw := wireBuf[:nn]
		if proto.IsControlPacket(raw) {
			if ctrl, openErr := proto.OpenControl(obfsKey, raw, plainBuf); openErr == nil {
				if !handleServerControlRetransmit(sender, ctrl, initialHello, okReply, origHello) {
					return
				}
			}
			continue
		}
		plain, gap, err := proto.OpenDataPacket(att.cipher, raw, plainBuf)
		if err != nil {
			continue
		}
		att.loss.Observe(len(plain), gap)
		atomic.AddInt64(&totalBytesFromClient, int64(len(plain)))
		nowNs := time.Now().UnixNano()
		_ = proto.ForEachFrame(plain, func(ft uint8, flowID uint32, payload []byte) error {
			processIncomingFrame(relay, att, ft, flowID, payload, nowNs)
			return nil
		})
	}
}

func relayEngineToClient(
	pctx context.Context,
	pcancel context.CancelFunc,
	wg *sync.WaitGroup,
	sender *serverSessionSender,
	att *cakeAttachment,
) {
	defer wg.Done()
	defer pcancel()
	lastTelemetry := time.Now()
	for pctx.Err() == nil {
		frame, ok := att.takeData(pctx)
		if !ok {
			return
		}
		nn := len(frame)
		var writeStarted time.Time
		if att.queue != nil {
			writeStarted = time.Now()
		}
		err := sender.sendFrame(frame)
		proto.PutPacketBuf(frame)
		if att.queue != nil {
			att.queue.NoteWrite(writeStarted, nn, err)
		}
		if err != nil {
			return
		}
		atomic.AddInt64(&totalBytesToClient, int64(nn))
		if time.Since(lastTelemetry) >= cakeControlWriteEvery {
			lastTelemetry = time.Now()
			loss, bps := att.loss.Snapshot()
			tel := proto.EncodeTelemetry(proto.PathTier(att.tier.Load()), loss, bps, uint16(att.rttNs.Load()/int64(time.Millisecond)), uint16(att.queueDepth()))
			att.offerFrame(proto.FrameTelemetry, 0, tel[:])
		}
	}
}
