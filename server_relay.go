package main

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"wdtt.local/proto"
)

const (
	wgRelayDownlinkBuf    = 512
	wgRelaySoftQueueLimit = 64
	wgRelayReadBatchSize  = 64
	wgRelaySocketBufSize  = 4 * 1024 * 1024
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

type deviceWGRelay struct {
	lastOrderReportNs atomic.Int64
	uplinkOrder       proto.TransportOrder
	key               string
	conn              *net.UDPConn
	isIPv4            bool
	mu                sync.Mutex
	attachments       map[*deviceWGAttachment]struct{}
	bySlot            map[uint32]*deviceWGAttachment
	maxAttempt        map[uint32]uint64
	order             []*deviceWGAttachment
	rrIndex           int
	rrCount           int
	closed            bool
	closedFlag        atomic.Bool
}

var deviceWGRelays = struct {
	sync.Mutex
	byKey map[string]*deviceWGRelay
}{byKey: make(map[string]*deviceWGRelay)}

func getOrCreateWGRelayLocked(key, wgEndpoint string) (*deviceWGRelay, bool, error) {
	if relay := deviceWGRelays.byKey[key]; relay != nil {
		return relay, false, nil
	}
	remote, err := net.ResolveUDPAddr("udp", wgEndpoint)
	if err != nil {
		return nil, false, err
	}
	conn, err := net.DialUDP("udp", nil, remote)
	if err != nil {
		return nil, false, err
	}
	_ = conn.SetReadBuffer(wgRelaySocketBufSize)
	_ = conn.SetWriteBuffer(wgRelaySocketBufSize)
	relay := &deviceWGRelay{
		key:         key,
		conn:        conn,
		isIPv4:      remote.IP != nil && remote.IP.To4() != nil,
		attachments: make(map[*deviceWGAttachment]struct{}),
		bySlot:      make(map[uint32]*deviceWGAttachment),
		maxAttempt:  make(map[uint32]uint64),
	}
	deviceWGRelays.byKey[key] = relay
	go relay.readLoop()
	return relay, true, nil
}

func acquireDeviceWGRelay(
	sessionID, wgEndpoint string,
	worker proto.Worker,
	clientConn net.PacketConn,
) (*deviceWGRelay, *deviceWGAttachment, error) {
	key := sessionID + "\x00" + wgEndpoint
	deviceWGRelays.Lock()
	defer deviceWGRelays.Unlock()

	relay, created, err := getOrCreateWGRelayLocked(key, wgEndpoint)
	if err != nil {
		return nil, nil, err
	}

	attachment := &deviceWGAttachment{
		slot:       worker.Slot,
		attempt:    worker.Attempt,
		conn:       clientConn,
		downstream: make(chan []byte, wgRelayDownlinkBuf),
	}
	if proto.MetricsEnabled.Load() {
		attachment.queue = proto.NewTransportQueue(wgRelayDownlinkBuf)
	}

	retiredConn, err := relay.attachWorker(worker, attachment)
	if err != nil {
		if created {
			relay.closeIfUnusedLocked(deviceWGRelays.byKey)
		}
		return nil, nil, err
	}
	if retiredConn != nil {
		_ = retiredConn.SetDeadline(time.Now())
	}
	return relay, attachment, nil
}

func (relay *deviceWGRelay) attachWorker(worker proto.Worker, attachment *deviceWGAttachment) (net.PacketConn, error) {
	var retiredConn net.PacketConn
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if worker.Valid() {
		prevAttempt := relay.maxAttempt[worker.Slot]
		if worker.Attempt < prevAttempt || (worker.Attempt == prevAttempt && relay.bySlot[worker.Slot] != nil) {
			return nil, errors.New("stale worker attempt")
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
	return retiredConn, nil
}

func (relay *deviceWGRelay) closeIfUnusedLocked(registry map[string]*deviceWGRelay) {
	relay.mu.Lock()
	empty := len(relay.attachments) == 0
	if empty && !relay.closed {
		relay.closed = true
		relay.closedFlag.Store(true)
		_ = relay.conn.Close()
	}
	relay.mu.Unlock()
	if empty && registry[relay.key] == relay {
		delete(registry, relay.key)
	}
}

func (relay *deviceWGRelay) removeAttachmentLocked(attachment *deviceWGAttachment) {
	delete(relay.attachments, attachment)
	attachment.drainDownlink()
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
		relay.closedFlag.Store(true)
		_ = relay.conn.Close()
	}
	relay.mu.Unlock()
	if empty && deviceWGRelays.byKey[relay.key] == relay {
		delete(deviceWGRelays.byKey, relay.key)
	}
}

func (relay *deviceWGRelay) writeFrom(attachment *deviceWGAttachment, packet []byte) error {
	if relay.closedFlag.Load() || attachment.isRetired() {
		return net.ErrClosed
	}
	if proto.MetricsEnabled.Load() {
		relay.uplinkOrder.Observe(packet)
		nowNs := time.Now().UnixNano()
		lastNs := relay.lastOrderReportNs.Load()
		if nowNs-lastNs >= int64(5*time.Second) && relay.lastOrderReportNs.CompareAndSwap(lastNs, nowNs) {
			relay.uplinkOrder.Report("server_uplink")
		}
	}
	_, err := relay.conn.Write(packet)
	return err
}

func (relay *deviceWGRelay) tryDispatchPass(pkt []byte, idx, nw, maxDepth int) bool {
	for offset := 0; offset < nw; offset++ {
		candidateIdx := (idx + offset) % nw
		candidate := relay.order[candidateIdx]
		if _, attached := relay.attachments[candidate]; !attached || candidate.isRetired() {
			continue
		}
		if maxDepth > 0 && candidate.queueDepth() >= maxDepth {
			continue
		}
		if candidate.offerData(pkt) {
			if offset == 0 {
				relay.rrCount++
				if relay.rrCount >= multipathRelayChunk {
					relay.rrIndex = (candidateIdx + 1) % nw
					relay.rrCount = 0
				}
			} else {
				relay.rrIndex = candidateIdx
				relay.rrCount = 1
			}
			return true
		}
	}
	return false
}

func (relay *deviceWGRelay) dispatchPacket(packet []byte) {
	pkt := proto.GetPacketBuf(len(packet))
	copy(pkt, packet)

	relay.mu.Lock()
	if relay.closed || len(relay.order) == 0 {
		relay.mu.Unlock()
		proto.PutPacketBuf(pkt)
		return
	}

	nw := len(relay.order)
	idx := relay.rrIndex % nw
	// Prefer uncongested paths (< wgRelaySoftQueueLimit) before spilling over
	// into deep queues, avoiding bufferbloat on slow/stalled TURN workers.
	sent := relay.tryDispatchPass(pkt, idx, nw, wgRelaySoftQueueLimit)
	if !sent {
		sent = relay.tryDispatchPass(pkt, idx, nw, 0)
	}
	if !sent {
		relay.rrIndex = (idx + 1) % nw
		relay.rrCount = 0
	}
	relay.mu.Unlock()

	if !sent {
		proto.PutPacketBuf(pkt)
	}
}

func (relay *deviceWGRelay) readLoop() {
	if runtime.GOOS == "linux" && relay.isIPv4 {
		relay.readBatchLoop()
		return
	}
	buf := make([]byte, 2048)
	for {
		n, err := relay.conn.Read(buf)
		if err != nil {
			return
		}
		relay.dispatchPacket(buf[:n])
	}
}

func (relay *deviceWGRelay) readBatchLoop() {
	batchConn := ipv4.NewPacketConn(relay.conn)
	messages := make([]ipv4.Message, wgRelayReadBatchSize)
	for i := range messages {
		messages[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	for {
		n, err := batchConn.ReadBatch(messages, 0)
		for i := 0; i < n; i++ {
			msg := &messages[i]
			if msg.N > 0 {
				relay.dispatchPacket(msg.Buffers[0][:msg.N])
			}
			msg.N = 0
		}
		if err != nil {
			return
		}
	}
}
