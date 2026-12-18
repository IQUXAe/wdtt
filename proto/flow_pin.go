package proto

import (
	"sync"
	"sync/atomic"
	"time"
)

const defaultFlowPinTTL = 30 * time.Second

// WorkerMetrics describes one active worker's live quality for multipath selection.
type WorkerMetrics struct {
	Slot         uint16
	Tier         PathTier
	RTTNs        int64
	LossPermille uint16
	DeliveryBps  uint32
	QueueDepth   int
	SoftLimit    int
}

// LossTracker computes rolling packet-loss permille (0..1000) and byte throughput per worker.
type LossTracker struct {
	received     atomic.Uint64
	lost         atomic.Uint64
	windowBytes  atomic.Uint64
	lastResetNs  atomic.Int64
	cachedLossPm atomic.Uint32
	cachedBps    atomic.Uint32
}

// Observe updates packet reception, gap losses, and delivered bytes.
func (lt *LossTracker) Observe(bytesLen int, gap uint64) {
	lt.received.Add(1)
	if gap > 0 {
		lt.lost.Add(gap)
	}
	if bytesLen > 0 {
		lt.windowBytes.Add(uint64(bytesLen))
	}
	now := time.Now().UnixNano()
	prev := lt.lastResetNs.Load()
	if prev == 0 {
		lt.lastResetNs.CompareAndSwap(0, now)
		return
	}
	elapsed := now - prev
	if elapsed >= int64(time.Second) && lt.lastResetNs.CompareAndSwap(prev, now) {
		rx := lt.received.Swap(0)
		lost := lt.lost.Swap(0)
		b := lt.windowBytes.Swap(0)
		total := rx + lost
		var pm uint32
		if total > 0 {
			pm = uint32((lost * 1000) / total)
			if pm > 1000 {
				pm = 1000
			}
		}
		lt.cachedLossPm.Store(pm)
		bps := (b * 8 * uint64(time.Second)) / uint64(elapsed)
		if bps > 0xFFFFFFFF {
			bps = 0xFFFFFFFF
		}
		lt.cachedBps.Store(uint32(bps))
	}
}

// Snapshot returns the most recent rolling loss permille and delivery rate in bps.
func (lt *LossTracker) Snapshot() (lossPermille uint16, deliveryBps uint32) {
	return uint16(lt.cachedLossPm.Load()), lt.cachedBps.Load()
}

type pinnedFlow struct {
	slot       uint16
	lastSeenNs int64
}

// FlowPinTable pins each 5-tuple FlowID to a stable healthy worker slot so
// packets within the same TCP/UDP flow never reorder across TURN relays.
type FlowPinTable struct {
	mu      sync.Mutex
	entries map[uint32]pinnedFlow
	ttlNs   int64
}

// NewFlowPinTable creates a flow pinning table with a default 30s idle expiration.
func NewFlowPinTable() *FlowPinTable {
	return &FlowPinTable{
		entries: make(map[uint32]pinnedFlow, 512),
		ttlNs:   int64(defaultFlowPinTTL),
	}
}

// Pin binds flowID directly to slot (used by server symmetric reverse routing).
func (t *FlowPinTable) Pin(flowID uint32, slot uint16, nowNs int64) {
	if t == nil || flowID == 0 || slot == 0 {
		return
	}
	t.mu.Lock()
	if len(t.entries) > 4096 {
		t.evictStaleLocked(nowNs)
	}
	t.entries[flowID] = pinnedFlow{slot: slot, lastSeenNs: nowNs}
	t.mu.Unlock()
}

// Lookup returns a currently pinned slot if fresh, or 0 if unassigned/expired.
func (t *FlowPinTable) Lookup(flowID uint32, nowNs int64) uint16 {
	if t == nil || flowID == 0 {
		return 0
	}
	t.mu.Lock()
	entry, ok := t.entries[flowID]
	if ok && nowNs-entry.lastSeenNs <= t.ttlNs {
		entry.lastSeenNs = nowNs
		t.entries[flowID] = entry
		t.mu.Unlock()
		return entry.slot
	}
	if ok {
		delete(t.entries, flowID)
	}
	t.mu.Unlock()
	return 0
}

func (t *FlowPinTable) evictStaleLocked(nowNs int64) {
	for id, entry := range t.entries {
		if nowNs-entry.lastSeenNs > t.ttlNs {
			delete(t.entries, id)
		}
	}
}

// SelectPinnedWorker chooses a stable worker for flowID among candidates,
// keeping existing fast/low-loss pins and assigning new flows to the best least-loaded path.
func SelectPinnedWorker(
	flowID uint32,
	candidates []WorkerMetrics,
	table *FlowPinTable,
	nowNs int64,
) (primaryIdx int, backupIdx int) {
	if len(candidates) == 0 {
		return -1, -1
	}
	minUDPRTT := bestTierRTT(candidates, PathTierUDP)
	pinnedSlot := table.Lookup(flowID, nowNs)
	if pinnedSlot != 0 {
		for i, c := range candidates {
			if c.Slot == pinnedSlot && workerHealthyForPin(c, minUDPRTT) {
				backupIdx = pickDistinctBackup(candidates, i, minUDPRTT)
				return i, backupIdx
			}
		}
	}
	primaryIdx = pickBestWorker(candidates, minUDPRTT)
	if primaryIdx >= 0 && table != nil && flowID != 0 {
		table.Pin(flowID, candidates[primaryIdx].Slot, nowNs)
	}
	backupIdx = pickDistinctBackup(candidates, primaryIdx, minUDPRTT)
	return primaryIdx, backupIdx
}

func bestTierRTT(candidates []WorkerMetrics, maxTier PathTier) int64 {
	var best int64
	for _, c := range candidates {
		if c.Tier <= maxTier && c.RTTNs > 0 && (best == 0 || c.RTTNs < best) {
			best = c.RTTNs
		}
	}
	return best
}

func workerHealthyForPin(c WorkerMetrics, minUDPRTT int64) bool {
	if c.SoftLimit > 0 && c.QueueDepth >= c.SoftLimit {
		return false
	}
	if c.LossPermille >= 50 { // >5% packet loss triggers flow migration
		return false
	}
	if c.Tier == PathTierUDP && minUDPRTT > 0 && !WithinFastRTT(c.RTTNs, minUDPRTT) {
		return false
	}
	return true
}

func workerScore(c WorkerMetrics, minUDPRTT int64) int64 {
	score := int64(c.Tier) * 1_000_000
	if minUDPRTT > 0 && c.Tier == PathTierUDP && !WithinFastRTT(c.RTTNs, minUDPRTT) {
		score += 500_000
	}
	score += int64(c.LossPermille) * 1_000
	score += int64(c.QueueDepth) * 200
	if c.RTTNs > 0 {
		score += c.RTTNs / int64(time.Millisecond)
	}
	return score
}

func pickBestWorker(candidates []WorkerMetrics, minUDPRTT int64) int {
	bestIdx := 0
	bestScore := workerScore(candidates[0], minUDPRTT)
	for i := 1; i < len(candidates); i++ {
		if s := workerScore(candidates[i], minUDPRTT); s < bestScore {
			bestScore = s
			bestIdx = i
		}
	}
	return bestIdx
}

func pickDistinctBackup(candidates []WorkerMetrics, primaryIdx int, minUDPRTT int64) int {
	bestIdx := -1
	var bestScore int64
	for i, c := range candidates {
		if i == primaryIdx {
			continue
		}
		s := workerScore(c, minUDPRTT)
		if bestIdx < 0 || s < bestScore {
			bestScore = s
			bestIdx = i
		}
	}
	return bestIdx
}
