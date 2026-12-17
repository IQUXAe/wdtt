package main

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"wdtt.local/proto"
)

type ownedPacketWriter interface {
	WriteOwnedTo([]byte, net.Addr) (int, error)
}

type serverSessionSender struct {
	conn      net.PacketConn
	owned     ownedPacketWriter
	remote    net.Addr
	key       []byte
	obfsCfg   *proto.ObfsConfig
	obfsWrite *proto.ObfsState

	mu  sync.Mutex
	buf []byte
}

func newServerSessionSender(conn net.PacketConn, remote net.Addr, key []byte) *serverSessionSender {
	owned, _ := conn.(ownedPacketWriter)
	return &serverSessionSender{
		conn:      conn,
		owned:     owned,
		remote:    remote,
		key:       key,
		obfsCfg:   proto.NewObfsConfig(),
		obfsWrite: proto.NewObfsState(),
		buf:       make([]byte, 0, 2048),
	}
}

func (s *serverSessionSender) sendControl(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, err := proto.SealControl(s.buf[:0], s.key, payload, s.obfsCfg, s.obfsWrite)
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

const readDeadlineRefreshInterval = 15 * time.Second

func (s *serverSessionSender) sendData(wgPacket []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owned != nil {
		buf := proto.GetPacketBuf(proto.DefaultPacketBufSize)
		wire, err := proto.MaskData(buf[:0], s.key, wgPacket, s.obfsCfg, s.obfsWrite)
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
	wire, err := proto.MaskData(s.buf[:0], s.key, wgPacket, s.obfsCfg, s.obfsWrite)
	if err != nil {
		return err
	}
	s.buf = wire[:0]
	_, err = s.conn.WriteTo(wire, s.remote)
	return err
}

func authenticateInitialHello(clientConn net.PacketConn, obfsKey []byte) ([]byte, string, proto.Worker, bool) {
	wireBuf := proto.GetPacketBuf(2048)
	plainBuf := proto.GetPacketBuf(2048)
	defer proto.PutPacketBuf(wireBuf)
	defer proto.PutPacketBuf(plainBuf)

	if err := clientConn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return nil, "", proto.Worker{}, false
	}
	n, _, err := clientConn.ReadFrom(wireBuf)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, "", proto.Worker{}, false
	}
	raw := wireBuf[:n]
	if !proto.IsControlPacket(raw) {
		return nil, "", proto.Worker{}, false
	}
	m, err := proto.OpenControl(obfsKey, raw, plainBuf)
	if err != nil {
		return nil, "", proto.Worker{}, false
	}
	plain := append([]byte(nil), plainBuf[:m]...)
	sessionID, worker, ok := proto.ParseHello(plain)
	if !ok {
		return nil, "", proto.Worker{}, false
	}
	return plain, sessionID, worker, true
}

func handleConn(ctx context.Context, clientConn net.PacketConn, remoteAddr net.Addr, wgEndpoint string, obfsKey []byte) {
	atomic.AddInt64(&totalConns, 1)

	initialHello, sessionID, worker, ok := authenticateInitialHello(clientConn, obfsKey)
	if !ok {
		return
	}

	relay, attachment, err := acquireDeviceWGRelay(sessionID, wgEndpoint, worker, clientConn)
	if err != nil {
		return
	}
	defer relay.release(attachment)

	sender := newServerSessionSender(clientConn, remoteAddr, obfsKey)
	if err := sender.sendControl(proto.HelloReplyOK); err != nil {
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

	var proxyWg sync.WaitGroup
	proxyWg.Add(2)
	go relayClientToWG(pctx, pcancel, &proxyWg, clientConn, sender, obfsKey, relay, attachment, initialHello, sessionID, worker)
	go relayWGToClient(pctx, pcancel, &proxyWg, sender, attachment)
	proxyWg.Wait()
}

func handleServerControlPacket(
	sender *serverSessionSender,
	attachment *deviceWGAttachment,
	ctrl, initialHello []byte,
	sessionID string,
	worker proto.Worker,
) (keepRunning bool) {
	if tier, rttNs, ok := proto.DecodePathFeedback(ctrl); ok {
		attachment.tier.Store(uint32(tier))
		if rttNs > 0 {
			attachment.rttNs.Store(proto.SmoothRTTNs(attachment.rttNs.Load(), rttNs))
		}
		return true
	}
	switch {
	case len(ctrl) == 1 && ctrl[0] == proto.KeepaliveByte:
		return sender.sendControl([]byte{proto.KeepaliveByte}) == nil
	case bytes.Equal(ctrl, initialHello):
		return sender.sendControl(proto.HelloReplyOK) == nil
	}
	// If a restarted worker reuses the same TURN external IP:port before the
	// idle timeout expires, retire this connection immediately so the next
	// hello retry attaches cleanly instead of waiting 90s.
	if newSession, newWorker, ok := proto.ParseHello(ctrl); ok {
		if newSession != sessionID || newWorker.Slot != worker.Slot || newWorker.Attempt > worker.Attempt {
			return false
		}
	}
	return true
}

func relayClientToWG(
	pctx context.Context,
	pcancel context.CancelFunc,
	proxyWg *sync.WaitGroup,
	clientConn net.PacketConn,
	sender *serverSessionSender,
	obfsKey []byte,
	relay *deviceWGRelay,
	attachment *deviceWGAttachment,
	initialHello []byte,
	sessionID string,
	worker proto.Worker,
) {
	defer proxyWg.Done()
	defer pcancel()
	wireBuf := proto.GetPacketBuf(2048)
	plainBuf := proto.GetPacketBuf(2048)
	defer proto.PutPacketBuf(wireBuf)
	defer proto.PutPacketBuf(plainBuf)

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
			m, openErr := proto.OpenControl(obfsKey, raw, plainBuf)
			if openErr == nil && !handleServerControlPacket(sender, attachment, plainBuf[:m], initialHello, sessionID, worker) {
				return
			}
			continue
		}
		m, unmaskErr := proto.UnmaskData(obfsKey, raw, plainBuf)
		if unmaskErr != nil || !proto.IsWireGuardPacket(plainBuf[:m]) {
			continue
		}
		if attachment.queue != nil {
			attachment.queue.Received.Add(uint64(m))
		}
		if err := relay.writeFrom(attachment, plainBuf[:m]); err != nil {
			return
		}
		atomic.AddInt64(&totalBytesFromClient, int64(m))
	}
}

func relayWGToClient(
	pctx context.Context,
	pcancel context.CancelFunc,
	proxyWg *sync.WaitGroup,
	sender *serverSessionSender,
	attachment *deviceWGAttachment,
) {
	defer proxyWg.Done()
	defer pcancel()
	for pctx.Err() == nil {
		packet, ok := attachment.takeData(pctx)
		if !ok {
			return
		}
		nn := len(packet)
		var writeStarted time.Time
		if attachment.queue != nil {
			writeStarted = time.Now()
		}
		err := sender.sendData(packet)
		proto.PutPacketBuf(packet)
		if attachment.queue != nil {
			attachment.queue.NoteWrite(writeStarted, nn, err)
		}
		if err != nil {
			return
		}
		atomic.AddInt64(&totalBytesToClient, int64(nn))
	}
}
