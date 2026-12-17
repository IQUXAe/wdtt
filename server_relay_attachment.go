package main

import (
	"context"
	"net"
	"sync/atomic"

	"wdtt.local/proto"
)

// A WireGuard peer has one roaming UDP endpoint. A deviceWGRelay gives all
// workers of one transport session a single stable source socket and multiplexes
// the already-encrypted WireGuard datagrams around it.
type deviceWGAttachment struct {
	slot       uint32
	attempt    uint64
	tier       atomic.Uint32
	rttNs      atomic.Int64
	retired    atomic.Bool
	conn       net.PacketConn
	queue      *proto.TransportQueue
	downstream chan []byte
}

func (a *deviceWGAttachment) isRetired() bool {
	return a.retired.Load()
}

func (a *deviceWGAttachment) queueDepth() int {
	if a.queue != nil {
		return len(a.queue.Items)
	}
	return len(a.downstream)
}

func (a *deviceWGAttachment) offerData(p []byte) bool {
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

func (a *deviceWGAttachment) takeData(ctx context.Context) ([]byte, bool) {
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

func (a *deviceWGAttachment) drainDownlink() {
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
