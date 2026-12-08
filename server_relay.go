package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"wdtt.local/proto"
)

// A WireGuard peer has one roaming UDP endpoint. A deviceWGRelay gives all
// workers of one transport session a single stable source socket and multiplexes
// the already-encrypted WireGuard datagrams around it.
type deviceWGAttachment struct {
	slot       uint32
	attempt    uint64
	retired    atomic.Bool
	conn       net.PacketConn
	queue      *proto.TransportQueue
	downstream chan []byte
}

func (a *deviceWGAttachment) isRetired() bool {
	return a.retired.Load()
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

func (a *deviceWGAttachment) drainMeasured() {
	if a.queue != nil {
		a.queue.Drain()
	}
}

type deviceWGRelay struct {
	lastOrderReport time.Time
	uplinkOrder     proto.TransportOrder
	key             string
	conn            *net.UDPConn
	mu              sync.Mutex
	attachments     map[*deviceWGAttachment]struct{}
	bySlot          map[uint32]*deviceWGAttachment
	maxAttempt      map[uint32]uint64
	order           []*deviceWGAttachment
	rrIndex         int
	rrCount         int
	closed          bool
}

var deviceWGRelays = struct {
	sync.Mutex
	byKey map[string]*deviceWGRelay
}{byKey: make(map[string]*deviceWGRelay)}

func acquireDeviceWGRelay(
	sessionID, wgEndpoint string,
	worker proto.Worker,
	clientConn net.PacketConn,
) (*deviceWGRelay, *deviceWGAttachment, error) {
	key := sessionID + "\x00" + wgEndpoint
	deviceWGRelays.Lock()
	defer deviceWGRelays.Unlock()

	relay := deviceWGRelays.byKey[key]
	created := false
	if relay == nil {
		remote, err := net.ResolveUDPAddr("udp", wgEndpoint)
		if err != nil {
			return nil, nil, err
		}
		conn, err := net.DialUDP("udp", nil, remote)
		if err != nil {
			return nil, nil, err
		}
		_ = conn.SetReadBuffer(2 * 1024 * 1024)
		_ = conn.SetWriteBuffer(2 * 1024 * 1024)
		relay = &deviceWGRelay{
			key:         key,
			conn:        conn,
			attachments: make(map[*deviceWGAttachment]struct{}),
			bySlot:      make(map[uint32]*deviceWGAttachment),
			maxAttempt:  make(map[uint32]uint64),
		}
		deviceWGRelays.byKey[key] = relay
		created = true
		go relay.readLoop()
	}

	attachment := &deviceWGAttachment{
		slot:       worker.Slot,
		attempt:    worker.Attempt,
		conn:       clientConn,
		downstream: make(chan []byte, 384),
	}
	if proto.MetricsEnabled.Load() {
		attachment.queue = proto.NewTransportQueue(384)
	}

	var retiredConn net.PacketConn
	relay.mu.Lock()
	if worker.Valid() {
		prevAttempt := relay.maxAttempt[worker.Slot]
		if worker.Attempt < prevAttempt || (worker.Attempt == prevAttempt && relay.bySlot[worker.Slot] != nil) {
			relay.mu.Unlock()
			if created {
				relay.closeIfUnusedLocked(deviceWGRelays.byKey)
			}
			return nil, nil, errors.New("stale worker attempt")
		}
		if old := relay.bySlot[worker.Slot]; old != nil {
			old.retired.Store(true)
			retiredConn = old.conn
			relay.removeAttachmentLocked(old)
		}
		relay.maxAttempt[worker.Slot] = worker.Attempt
		relay.bySlot[worker.Slot] = attachment
	}
	relay.attachments[attachment] = struct{}{}
	relay.order = append(relay.order, attachment)
	relay.mu.Unlock()

	if retiredConn != nil {
		_ = retiredConn.SetDeadline(time.Now())
	}
	return relay, attachment, nil
}

func (relay *deviceWGRelay) closeIfUnusedLocked(registry map[string]*deviceWGRelay) {
	relay.mu.Lock()
	empty := len(relay.attachments) == 0
	if empty && !relay.closed {
		relay.closed = true
		_ = relay.conn.Close()
	}
	relay.mu.Unlock()
	if empty && registry[relay.key] == relay {
		delete(registry, relay.key)
	}
}

func (relay *deviceWGRelay) removeAttachmentLocked(attachment *deviceWGAttachment) {
	delete(relay.attachments, attachment)
	attachment.drainMeasured()
	for i, candidate := range relay.order {
		if candidate == attachment {
			relay.order = append(relay.order[:i], relay.order[i+1:]...)
			break
		}
	}
	if len(relay.order) == 0 {
		relay.rrIndex = 0
		relay.rrCount = 0
	} else {
		relay.rrIndex %= len(relay.order)
	}
}

func (relay *deviceWGRelay) release(attachment *deviceWGAttachment) {
	if relay == nil || attachment == nil {
		return
	}
	deviceWGRelays.Lock()
	defer deviceWGRelays.Unlock()
	relay.mu.Lock()
	attachment.retired.Store(true)
	if attachment.slot != 0 && relay.bySlot[attachment.slot] == attachment {
		delete(relay.bySlot, attachment.slot)
	}
	relay.removeAttachmentLocked(attachment)
	empty := len(relay.attachments) == 0
	if empty && !relay.closed {
		relay.uplinkOrder.Report("server_uplink")
		relay.closed = true
		_ = relay.conn.Close()
	}
	relay.mu.Unlock()
	if empty && deviceWGRelays.byKey[relay.key] == relay {
		delete(deviceWGRelays.byKey, relay.key)
	}
}

func (relay *deviceWGRelay) writeFrom(attachment *deviceWGAttachment, packet []byte) error {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.closed {
		return net.ErrClosed
	}
	if _, ok := relay.attachments[attachment]; !ok || attachment.isRetired() {
		return net.ErrClosed
	}
	relay.uplinkOrder.Observe(packet)
	if proto.MetricsEnabled.Load() && time.Since(relay.lastOrderReport) >= 5*time.Second {
		relay.uplinkOrder.Report("server_uplink")
		relay.lastOrderReport = time.Now()
	}
	_, err := relay.conn.Write(packet)
	return err
}

func (relay *deviceWGRelay) nextAttachmentLocked() *deviceWGAttachment {
	if relay.closed || len(relay.order) == 0 {
		return nil
	}
	for attempts := 0; attempts < len(relay.order); attempts++ {
		index := relay.rrIndex % len(relay.order)
		attachment := relay.order[index]
		if _, attached := relay.attachments[attachment]; attached && !attachment.isRetired() {
			relay.rrCount++
			if relay.rrCount >= multipathRelayChunk {
				relay.rrIndex = (index + 1) % len(relay.order)
				relay.rrCount = 0
			}
			return attachment
		}
		relay.rrIndex = (index + 1) % len(relay.order)
		relay.rrCount = 0
	}
	return nil
}

func (relay *deviceWGRelay) dispatchPacket(packet []byte) {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if chosen := relay.nextAttachmentLocked(); chosen != nil {
		chosen.offerData(append([]byte(nil), packet...))
	}
}

func (relay *deviceWGRelay) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, err := relay.conn.Read(buf)
		if err != nil {
			return
		}
		relay.dispatchPacket(buf[:n])
	}
}

var bufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 2048)
		return &b
	},
}

func getBuf() *[]byte  { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { bufPool.Put(b) }
