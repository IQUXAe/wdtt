package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wdtt.local/proto"
)

// A WireGuard peer has one roaming UDP endpoint. A deviceWGRelay gives all
// workers of one device a single stable source socket and multiplexes the
// already-encrypted WireGuard datagrams around it.
type deviceWGAttachment struct {
	lease      atomic.Pointer[accessWorkerLease]
	queue      *proto.TransportQueue
	downstream chan []byte
}

func (a *deviceWGAttachment) isRetired() bool {
	lease := a.lease.Load()
	return lease != nil && lease.retired.Load()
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
	a.queue.Drain()
}

type deviceWGRelay struct {
	lastOrderReport time.Time
	uplinkOrder     proto.TransportOrder
	key             string
	conn            *net.UDPConn
	mu              sync.Mutex
	attachments     map[*deviceWGAttachment]struct{}
	order           []*deviceWGAttachment
	rrIndex         int
	rrCount         int
	closed          bool
}

var deviceWGRelays = struct {
	sync.Mutex
	byKey map[string]*deviceWGRelay
}{byKey: make(map[string]*deviceWGRelay)}

func acquireDeviceWGRelay(deviceID, wgEndpoint string) (*deviceWGRelay, *deviceWGAttachment, error) {
	key := deviceID + "\x00" + wgEndpoint
	deviceWGRelays.Lock()
	defer deviceWGRelays.Unlock()

	relay := deviceWGRelays.byKey[key]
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
		}
		deviceWGRelays.byKey[key] = relay
		go relay.readLoop()
	}
	attachment := &deviceWGAttachment{downstream: make(chan []byte, 384)}
	if proto.MetricsEnabled.Load() {
		attachment.queue = proto.NewTransportQueue(384)
	}
	// The registry lock protects lookup/lifetime, not the readers of this
	// relay. Publication must use the same lock as dispatch and release.
	relay.mu.Lock()
	relay.attachments[attachment] = struct{}{}
	relay.order = append(relay.order, attachment)
	relay.mu.Unlock()
	return relay, attachment, nil
}

func (relay *deviceWGRelay) release(attachment *deviceWGAttachment) {
	if relay == nil || attachment == nil {
		return
	}
	deviceWGRelays.Lock()
	defer deviceWGRelays.Unlock()
	relay.mu.Lock()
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

func deviceLogRef(deviceID string) string {
	clean := strings.TrimSpace(deviceID)
	if clean == "" {
		return "unknown"
	}
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:6])
}

var bufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 2048)
		return &b
	},
}

func getBuf() *[]byte  { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { bufPool.Put(b) }
