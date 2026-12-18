package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"cake-net/proto"
)

type cakeRelay struct {
	sessionID  string
	clientPub  [proto.X25519KeyLen]byte
	clientAddr [4]byte
	sEphPriv   [proto.X25519KeyLen]byte
	sEphPub    [proto.X25519KeyLen]byte

	tun      tunDevice
	streams  *streamManager
	flowPins *proto.FlowPinTable

	mu          sync.Mutex
	attachments map[*cakeAttachment]struct{}
	bySlot      map[uint16]*cakeAttachment
	maxAttempt  map[uint16]uint64
	order       []*cakeAttachment
	closed      bool
	closedFlag  atomic.Bool
}

var cakeRelays = struct {
	sync.Mutex
	bySession map[string]*cakeRelay
	byIP      map[[4]byte]*cakeRelay
}{
	bySession: make(map[string]*cakeRelay),
	byIP:      make(map[[4]byte]*cakeRelay),
}

func acquireCakeRelay(
	parentCtx context.Context,
	tun tunDevice,
	sessionID string,
	clientPub [proto.X25519KeyLen]byte,
	clientAddr [4]byte,
	slot uint16,
	attempt uint64,
	clientConn net.PacketConn,
) (*cakeRelay, *cakeAttachment, error) {
	cakeRelays.Lock()
	defer cakeRelays.Unlock()

	relay, err := getOrCreateRelayLocked(parentCtx, tun, sessionID, clientPub, clientAddr)
	if err != nil {
		return nil, nil, err
	}
	if subtle.ConstantTimeCompare(relay.clientPub[:], clientPub[:]) != 1 || relay.clientAddr != clientAddr {
		return nil, nil, errors.New("session key mismatch")
	}

	attachment := &cakeAttachment{
		slot:       slot,
		attempt:    attempt,
		conn:       clientConn,
		downstream: make(chan []byte, cakeDownlinkBuf),
	}
	if proto.MetricsEnabled.Load() {
		attachment.queue = proto.NewTransportQueue(cakeDownlinkBuf)
	}

	retiredConn, err := relay.attachWorker(slot, attempt, attachment)
	if err != nil {
		relay.closeIfUnusedLocked(cakeRelays.bySession, cakeRelays.byIP)
		return nil, nil, err
	}
	if retiredConn != nil {
		_ = retiredConn.SetDeadline(time.Now())
	}
	return relay, attachment, nil
}

func getOrCreateRelayLocked(
	parentCtx context.Context,
	tun tunDevice,
	sessionID string,
	clientPub [proto.X25519KeyLen]byte,
	clientAddr [4]byte,
) (*cakeRelay, error) {
	if r := cakeRelays.bySession[sessionID]; r != nil {
		return r, nil
	}
	ephPriv, ephPub, err := proto.GenerateRawX25519KeyPair()
	if err != nil {
		return nil, err
	}
	relay := &cakeRelay{
		sessionID:   sessionID,
		clientPub:   clientPub,
		clientAddr:  clientAddr,
		sEphPriv:    ephPriv,
		sEphPub:     ephPub,
		tun:         tun,
		flowPins:    proto.NewFlowPinTable(),
		attachments: make(map[*cakeAttachment]struct{}),
		bySlot:      make(map[uint16]*cakeAttachment),
		maxAttempt:  make(map[uint16]uint64),
	}
	relay.streams = newStreamManager(parentCtx, relay)
	cakeRelays.bySession[sessionID] = relay
	if clientAddr != ([4]byte{}) {
		cakeRelays.byIP[clientAddr] = relay
	}
	return relay, nil
}

func (r *cakeRelay) attachWorker(slot uint16, attempt uint64, att *cakeAttachment) (net.PacketConn, error) {
	var retiredConn net.PacketConn
	r.mu.Lock()
	defer r.mu.Unlock()
	if slot > 0 {
		prevAttempt := r.maxAttempt[slot]
		if attempt < prevAttempt || (attempt == prevAttempt && r.bySlot[slot] != nil) {
			return nil, errors.New("stale worker attempt")
		}
		if old := r.bySlot[slot]; old != nil {
			old.retired.Store(true)
			retiredConn = old.conn
			r.removeAttachmentLocked(old)
		}
		r.maxAttempt[slot] = attempt
		r.bySlot[slot] = att
	}
	r.attachments[att] = struct{}{}
	r.order = append(r.order, att)
	return retiredConn, nil
}

func (r *cakeRelay) closeIfUnusedLocked(bySession map[string]*cakeRelay, byIP map[[4]byte]*cakeRelay) {
	r.mu.Lock()
	empty := len(r.attachments) == 0
	if empty && !r.closed {
		r.closed = true
		r.closedFlag.Store(true)
	}
	r.mu.Unlock()
	if empty {
		if r.streams != nil {
			r.streams.close()
		}
		if bySession[r.sessionID] == r {
			delete(bySession, r.sessionID)
		}
		if byIP[r.clientAddr] == r {
			delete(byIP, r.clientAddr)
		}
	}
}

func (r *cakeRelay) removeAttachmentLocked(att *cakeAttachment) {
	delete(r.attachments, att)
	att.drainDownlink()
	for i, c := range r.order {
		if c == att {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
}

func (r *cakeRelay) release(att *cakeAttachment) {
	if r == nil || att == nil {
		return
	}
	cakeRelays.Lock()
	defer cakeRelays.Unlock()
	r.mu.Lock()
	att.retired.Store(true)
	if att.slot != 0 && r.bySlot[att.slot] == att {
		delete(r.bySlot, att.slot)
	}
	r.removeAttachmentLocked(att)
	r.mu.Unlock()
	r.closeIfUnusedLocked(cakeRelays.bySession, cakeRelays.byIP)
}

func (r *cakeRelay) writeTUN(ipPacket []byte) {
	if r.closedFlag.Load() || r.tun == nil || len(ipPacket) < 20 || ipPacket[0]>>4 != 4 {
		return
	}
	if r.clientAddr != ([4]byte{}) && ([4]byte(ipPacket[12:16]) != r.clientAddr) {
		return
	}
	_ = r.tun.WritePacket(ipPacket)
}

func readTUNLoop(ctx context.Context, tun tunDevice) {
	if tun == nil {
		return
	}
	buf := make([]byte, proto.DefaultPacketBufSize)
	for ctx.Err() == nil {
		n, err := tun.ReadPacket(buf)
		if err != nil {
			return
		}
		if n < 20 || buf[0]>>4 != 4 {
			continue
		}
		var dstIP [4]byte
		copy(dstIP[:], buf[16:20])
		cakeRelays.Lock()
		relay := cakeRelays.byIP[dstIP]
		cakeRelays.Unlock()
		if relay != nil {
			relay.dispatchL3Downlink(buf[:n])
		}
	}
}

func parsePeerIPv4(cidr string) ([4]byte, bool) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() {
		return [4]byte{}, false
	}
	return prefix.Addr().As4(), true
}

func (r *cakeRelay) snapshotCandidatesLocked() ([]*cakeAttachment, []proto.WorkerMetrics) {
	atts := make([]*cakeAttachment, 0, len(r.order))
	metrics := make([]proto.WorkerMetrics, 0, len(r.order))
	for _, att := range r.order {
		if att.isRetired() {
			continue
		}
		atts = append(atts, att)
		metrics = append(metrics, att.metricsSnapshot())
	}
	return atts, metrics
}

func (r *cakeRelay) dispatchL3Downlink(ipPacket []byte) {
	if r == nil || r.closedFlag.Load() || len(ipPacket) < 20 {
		return
	}
	flowID := proto.ComputeFlowID(ipPacket)
	nowNs := time.Now().UnixNano()

	r.mu.Lock()
	if r.closed || len(r.order) == 0 {
		r.mu.Unlock()
		return
	}
	atts, metrics := r.snapshotCandidatesLocked()
	r.mu.Unlock()

	primaryIdx, backupIdx := proto.SelectPinnedWorker(flowID, metrics, r.flowPins, nowNs)
	if primaryIdx < 0 {
		return
	}
	atts[primaryIdx].offerFrame(proto.FrameL3IP, flowID, ipPacket)
	if backupIdx >= 0 && proto.IsSmallCriticalPacket(ipPacket) {
		atts[backupIdx].offerFrame(proto.FrameL3IP, flowID, ipPacket)
	}
}

func (r *cakeRelay) pickL4Attachment(preferredSlot uint16, flowID uint32) *cakeAttachment {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || len(r.order) == 0 {
		return nil
	}
	if att := r.bySlot[preferredSlot]; att != nil && !att.isRetired() {
		return att
	}
	atts, metrics := r.snapshotCandidatesLocked()
	idx, _ := proto.SelectPinnedWorker(flowID, metrics, r.flowPins, time.Now().UnixNano())
	if idx < 0 {
		return nil
	}
	return atts[idx]
}

func (r *cakeRelay) dispatchL4SeqData(preferredSlot uint16, streamID, seq uint32, data []byte) {
	if att := r.pickL4Attachment(preferredSlot, streamID); att != nil {
		att.offerSeqFrame(proto.FrameL4Data, streamID, seq, data)
	}
}

func (r *cakeRelay) dispatchL4Control(preferredSlot uint16, streamID uint32, frameType uint8, payload []byte) {
	if att := r.pickL4Attachment(preferredSlot, streamID); att != nil {
		att.offerFrame(frameType, streamID, payload)
	}
}

func revokeMissingPeers(allowed map[[proto.X25519KeyLen]byte]struct{}) {
	cakeRelays.Lock()
	var drop []*cakeRelay
	for _, r := range cakeRelays.bySession {
		if _, ok := allowed[r.clientPub]; !ok {
			drop = append(drop, r)
		}
	}
	cakeRelays.Unlock()

	for _, r := range drop {
		r.mu.Lock()
		for _, att := range r.order {
			att.retired.Store(true)
			if att.conn != nil {
				_ = att.conn.SetDeadline(time.Now())
			}
		}
		r.mu.Unlock()
	}
}
