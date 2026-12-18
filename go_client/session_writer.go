package main

import (
	"net"
	"sync"
	"time"

	"cake-net/proto"
)

type sessionWriter struct {
	relay      net.PacketConn
	fast       fastTURNConn
	peer       *net.UDPAddr
	wc         *proto.WorkerCipher
	slot       *WorkerSlot
	mu         sync.Mutex
	wireBuf    []byte
	frameBuf   []byte
	lastDeadln time.Time
}

func newSessionWriter(relay net.PacketConn, peer *net.UDPAddr, wc *proto.WorkerCipher, slot *WorkerSlot) *sessionWriter {
	fast, _ := relay.(fastTURNConn)
	return &sessionWriter{
		relay:    relay,
		fast:     fast,
		peer:     peer,
		wc:       wc,
		slot:     slot,
		wireBuf:  make([]byte, 0, readBufSize+proto.MaxWireOverhead),
		frameBuf: make([]byte, 0, proto.DefaultPacketBufSize),
	}
}

func (w *sessionWriter) writeSingleFrame(frameType uint8, flowID uint32, payload []byte, batched bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.frameBuf = proto.AppendFrame(w.frameBuf[:0], frameType, flowID, payload, batched)
	wire, err := proto.SealDataInto(w.wireBuf[:0], 0, w.wc, w.frameBuf)
	if err != nil {
		return err
	}
	w.wireBuf = wire[:0]
	if now := time.Now(); w.lastDeadln.IsZero() || now.Sub(w.lastDeadln) >= writeDeadlineRefreshInterval {
		_ = w.relay.SetWriteDeadline(now.Add(dataWriteTimeout))
		w.lastDeadln = now
	}
	_, err = w.relay.WriteTo(wire, w.peer)
	return err
}

func (w *sessionWriter) writeBatch(items []outboundFrame) error {
	if w.fast != nil {
		if ch := w.fast.BoundChannel(); ch != 0 && len(items) >= 1 {
			return w.writeFastChannelBatch(items, ch)
		}
	}
	if len(items) > 1 && canCoalesceFrames(items) {
		return w.writeCoalesced(items)
	}
	for _, item := range items {
		if err := w.writeSingleFrame(item.frameType, item.flowID, item.payload, false); err != nil {
			return err
		}
	}
	return nil
}

func canCoalesceFrames(items []outboundFrame) bool {
	total := 0
	for _, it := range items {
		total += proto.FrameHeaderLen + 2 + len(it.payload)
	}
	return total <= proto.DefaultMTU
}

func (w *sessionWriter) writeCoalesced(items []outboundFrame) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.frameBuf = w.frameBuf[:0]
	for _, it := range items {
		w.frameBuf = proto.AppendFrame(w.frameBuf, it.frameType, it.flowID, it.payload, true)
	}
	wire, err := proto.SealDataInto(w.wireBuf[:0], 0, w.wc, w.frameBuf)
	if err != nil {
		return err
	}
	w.wireBuf = wire[:0]
	if now := time.Now(); w.lastDeadln.IsZero() || now.Sub(w.lastDeadln) >= writeDeadlineRefreshInterval {
		_ = w.relay.SetWriteDeadline(now.Add(dataWriteTimeout))
		w.lastDeadln = now
	}
	_, err = w.relay.WriteTo(wire, w.peer)
	return err
}

func (w *sessionWriter) writeFastChannelBatch(items []outboundFrame, ch uint16) error {
	toRecycle := make([][]byte, 0, len(items))
	defer func() {
		for _, b := range toRecycle {
			proto.PutPacketBuf(b)
		}
	}()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fast.StartWriteBatch()
	for _, it := range items {
		w.frameBuf = proto.AppendFrame(w.frameBuf[:0], it.frameType, it.flowID, it.payload, false)
		rawBuf := proto.GetPacketBuf(len(w.frameBuf) + proto.MaxWireOverhead)
		wire, err := proto.SealDataInto(rawBuf[:0], proto.HeadroomBytes, w.wc, w.frameBuf)
		if err != nil {
			proto.PutPacketBuf(rawBuf)
			_ = w.fast.FlushWriteBatch()
			return err
		}
		toRecycle = append(toRecycle, wire)
		if err := w.fast.WriteChannelData(wire, ch); err != nil {
			_ = w.fast.FlushWriteBatch()
			return err
		}
	}
	return w.fast.FlushWriteBatch()
}

func (w *sessionWriter) sendKeepaliveAndTelemetry(_ time.Time) bool {
	nowNs := time.Now().UnixNano()
	ping := proto.EncodePingPong(nowNs, w.slot.lossPermille())
	if err := w.writeSingleFrame(proto.FramePing, 0, ping[:], false); err != nil {
		return false
	}
	rttMs := uint16(min(w.slot.LastRTTNs.Load()/int64(time.Millisecond), 65535))
	tel := proto.EncodeTelemetry(
		proto.PathTierFromKind(w.slot.pathKind),
		w.slot.lossPermille(),
		w.slot.deliveryBps(),
		rttMs,
		uint16(min(w.slot.queueDepth(), 65535)),
	)
	_ = w.writeSingleFrame(proto.FrameTelemetry, 0, tel[:], false)
	return true
}
