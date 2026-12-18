package proto

import "sync"

const replayWindowBits = 2048

// ReplayWindow is a per-worker 2048-bit sliding anti-replay window.
// Keeping one window per WorkerSlot avoids cross-worker reorder rejection.
type ReplayWindow struct {
	mu          sync.Mutex
	initialized bool
	last        uint64
	bitmap      [replayWindowBits / 64]uint64
}

// ReconstructSeq expands a 32-bit wire sequence number relative to the window.
func (w *ReplayWindow) reconstructLocked(seq32 uint32) uint64 {
	if !w.initialized {
		return uint64(seq32)
	}
	baseHigh := w.last &^ uint64(0xFFFFFFFF)
	candidate := baseHigh | uint64(seq32)
	// Handle 32-bit wrap or backward skew within +/- 2^31.
	if candidate > w.last && candidate-w.last > (1<<31) && baseHigh >= (1<<32) {
		candidate -= 1 << 32
	} else if candidate < w.last && w.last-candidate > (1<<31) {
		candidate += 1 << 32
	}
	return candidate
}

// Check verifies whether seq32 is fresh without mutating the window state.
// Call Accept only after AEAD verification succeeds.
func (w *ReplayWindow) Check(seq32 uint32) (uint64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	seq := w.reconstructLocked(seq32)
	if !w.initialized {
		return seq, true
	}
	if seq > w.last {
		return seq, true
	}
	diff := w.last - seq
	if diff >= replayWindowBits {
		return 0, false
	}
	word := diff >> 6
	bit := diff & 63
	return seq, (w.bitmap[word] & (uint64(1) << bit)) == 0
}

// Accept records an authenticated counter into the sliding window and returns
// how many sequence numbers were skipped ahead since the previous highest seq
// (used for passive packet-loss estimation).
func (w *ReplayWindow) Accept(seq uint64) (gap uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.initialized {
		w.initialized = true
		w.last = seq
		w.bitmap[0] = 1
		return seq
	}
	if seq > w.last {
		shift := seq - w.last
		if shift > 1 {
			gap = shift - 1
		}
		w.shiftLocked(shift)
		w.last = seq
		w.bitmap[0] |= 1
		return gap
	}
	diff := w.last - seq
	if diff >= replayWindowBits {
		return 0
	}
	word := diff >> 6
	bit := diff & 63
	w.bitmap[word] |= uint64(1) << bit
	return 0
}

func (w *ReplayWindow) shiftLocked(shift uint64) {
	if shift >= replayWindowBits {
		clear(w.bitmap[:])
		return
	}
	words := int(shift >> 6)
	bits := uint(shift & 63)
	n := len(w.bitmap)
	for i := n - 1; i >= 0; i-- {
		var val uint64
		if i-words >= 0 {
			val = w.bitmap[i-words] << bits
			if bits > 0 && i-words-1 >= 0 {
				val |= w.bitmap[i-words-1] >> (64 - bits)
			}
		}
		w.bitmap[i] = val
	}
}
