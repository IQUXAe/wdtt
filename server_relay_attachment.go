package main

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
)

const (
	cakeDownlinkBuf       = 512
	cakeSoftQueueLimit    = 64
	cakeReadBatchSize     = 64
	cakeControlWriteEvery = time.Second
)

type cakeAttachment struct {
	slot       uint16
	attempt    uint64
	tier       atomic.Uint32
	rttNs      atomic.Int64
	lossPm     atomic.Uint32
	queueHint  atomic.Uint32
	retired    atomic.Bool
	conn       net.PacketConn
	cipher     *proto.WorkerCipher
	loss       proto.LossTracker
	queue      *proto.TransportQueue
	downstream chan []byte
}

func (a *cakeAttachment) isRetired() bool {
	return a.retired.Load()
}

func (a *cakeAttachment) queueDepth() int {
	if a.queue != nil {
		return len(a.queue.Items)
	}
	return len(a.downstream)
}

func (a *cakeAttachment) offerData(p []byte) bool {
	if a.isRetired() {
		return false
	}
	if a.queue != nil {
		return a.queue.Offer(p)
	}
	select {
	case a.downstream <- p:
		return true
	default:
		return false
	}
}

func (a *cakeAttachment) offerFrame(frameType uint8, flowID uint32, payload []byte) bool {
	if a.isRetired() {
		return false
	}
	frame := proto.AppendFrame(proto.GetPacketBuf(0)[:0], frameType, flowID, payload, false)
	if !a.offerData(frame) {
		proto.PutPacketBuf(frame)
		return false
	}
	return true
}

func (a *cakeAttachment) offerSeqFrame(frameType uint8, flowID, seq uint32, payload []byte) bool {
	if a.isRetired() {
		return false
	}
	buf := proto.GetPacketBuf(proto.FrameHeaderLen + 4 + len(payload))
	buf = buf[:proto.FrameHeaderLen+4+len(payload)]
	buf[0] = frameType
	buf[1] = 0
	binary.BigEndian.PutUint32(buf[2:6], flowID)
	binary.BigEndian.PutUint32(buf[6:10], seq)
	copy(buf[10:], payload)
	if !a.offerData(buf) {
		proto.PutPacketBuf(buf)
		return false
	}
	return true
}

func (a *cakeAttachment) takeData(ctx context.Context) ([]byte, bool) {
	if a.queue == nil {
		select {
		case p := <-a.downstream:
			return p, true
		case <-ctx.Done():
			return nil, false
		}
	}
	p, ok := a.queue.Take(ctx)
	if ok {
		a.queue.NoteDequeue(p)
	}
	return p.Data, ok
}

func (a *cakeAttachment) drainDownlink() {
	if a.queue != nil {
		for {
			select {
			case item := <-a.queue.Items:
				proto.PutPacketBuf(item.Data)
			default:
				return
			}
		}
	}
	for {
		select {
		case pkt := <-a.downstream:
			proto.PutPacketBuf(pkt)
		default:
			return
		}
	}
}

func (a *cakeAttachment) metricsSnapshot() proto.WorkerMetrics {
	rxLoss, rxBps := a.loss.Snapshot()
	loss := max(rxLoss, uint16(a.lossPm.Load()))
	return proto.WorkerMetrics{
		Slot:         a.slot,
		Tier:         proto.PathTier(a.tier.Load()),
		RTTNs:        a.rttNs.Load(),
		LossPermille: loss,
		DeliveryBps:  rxBps,
		QueueDepth:   max(a.queueDepth(), int(a.queueHint.Load())),
		SoftLimit:    cakeSoftQueueLimit,
	}
}

var _ = sync.Mutex{}
