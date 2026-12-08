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
	wgRelayDownlinkBuf   = 1024
	wgRelayReadBatchSize = 64
	wgRelaySocketBufSize = 4 * 1024 * 1024
)

var downlinkBufPool = sync.Pool{
	New: func() any {
		return make([]byte, 2048)
	},
}

func getDownlinkBuf(size int) []byte {
	b := downlinkBufPool.Get().([]byte)
	if cap(b) < size {
		b = make([]byte, size)
	}
	return b[:size]
}

func putDownlinkBuf(b []byte) {
	if cap(b) < 2048 {
		return
	}
	downlinkBufPool.Put(b[:cap(b)])
}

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

func (a *deviceWGAttachment) drainDownlink() {
	if a.queue != nil {
		for {
			select {
			case item := <-a.queue.Items:
				putDownlinkBuf(item.Data)
			default:
				return
			}
		}
	}
	for {
		select {
		case pkt := <-a.downstream:
			putDownlinkBuf(pkt)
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
		_ = conn.SetReadBuffer(wgRelaySocketBufSize)
		_ = conn.SetWriteBuffer(wgRelaySocketBufSize)
		relay = &deviceWGRelay{
			key:         key,
			conn:        conn,
			isIPv4:      remote.IP != nil && remote.IP.To4() != nil,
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
		downstream: make(chan []byte, wgRelayDownlinkBuf),
	}
	if proto.MetricsEnabled.Load() {
		attachment.queue = proto.NewTransportQueue(wgRelayDownlinkBuf)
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

func (relay *deviceWGRelay) dispatchPacket(packet []byte) {
	pkt := getDownlinkBuf(len(packet))
	copy(pkt, packet)

	relay.mu.Lock()
	if relay.closed || len(relay.order) == 0 {
		relay.mu.Unlock()
		putDownlinkBuf(pkt)
		return
	}

	nw := len(relay.order)
	idx := relay.rrIndex % nw
	sent := false
	for offset := 0; offset < nw; offset++ {
		candidateIdx := (idx + offset) % nw
		candidate := relay.order[candidateIdx]
		if _, attached := relay.attachments[candidate]; !attached || candidate.isRetired() {
			continue
		}
		if candidate.offerData(pkt) {
			sent = true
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
			break
		}
	}
	if !sent {
		relay.rrIndex = (idx + 1) % nw
		relay.rrCount = 0
	}
	relay.mu.Unlock()

	if !sent {
		putDownlinkBuf(pkt)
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

var bufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 2048)
		return &b
	},
}

func getBuf() *[]byte  { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { bufPool.Put(b) }
