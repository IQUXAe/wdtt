package proto

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// MetricsEnabled gates opt-in transport queue and packet-order telemetry.
// No addresses, payloads, keys, or credentials enter these measurements.
var MetricsEnabled atomic.Bool

var transportMetricIDs atomic.Uint64

// TimedDatagram pairs a buffered packet with its queue entry timestamp.
type TimedDatagram struct {
	Data   []byte
	Queued time.Time
}

// TransportHistogram tracks latency buckets in nanoseconds/milliseconds.
type TransportHistogram struct {
	buckets [8]atomic.Uint64
}

// Observe records a duration into the matching latency bucket.
func (h *TransportHistogram) Observe(d time.Duration) {
	limits := [...]time.Duration{
		time.Millisecond,
		3 * time.Millisecond,
		10 * time.Millisecond,
		30 * time.Millisecond,
		100 * time.Millisecond,
		300 * time.Millisecond,
		time.Second,
	}
	i := 0
	for i < len(limits) && d > limits[i] {
		i++
	}
	h.buckets[i].Add(1)
}

// Snapshot returns a point-in-time copy of all histogram bucket counters.
func (h *TransportHistogram) Snapshot() [8]uint64 {
	var v [8]uint64
	for i := range v {
		v[i] = h.buckets[i].Load()
	}
	return v
}

// TransportQueue measures queue depth, drops, wait time, and write latency.
type TransportQueue struct {
	Items    chan TimedDatagram
	Received atomic.Uint64

	id          uint64
	enqueued    atomic.Uint64
	bytes       atomic.Uint64
	full        atomic.Uint64
	written     atomic.Uint64
	writeErrors atomic.Uint64
	wait        TransportHistogram
	write       TransportHistogram
}

// NewTransportQueue creates a bounded queue with a unique process-local path ID.
func NewTransportQueue(capacity int) *TransportQueue {
	return &TransportQueue{
		Items: make(chan TimedDatagram, capacity),
		id:    transportMetricIDs.Add(1),
	}
}

// Offer enqueues a datagram without blocking, returning false when full.
func (q *TransportQueue) Offer(p []byte) bool {
	select {
	case q.Items <- TimedDatagram{Data: p, Queued: time.Now()}:
		q.enqueued.Add(1)
		q.bytes.Add(uint64(len(p)))
		return true
	default:
		q.full.Add(1)
		return false
	}
}

// Take blocks until a datagram is available or ctx is cancelled.
func (q *TransportQueue) Take(ctx context.Context) (TimedDatagram, bool) {
	if ctx.Err() != nil {
		return TimedDatagram{}, false
	}
	select {
	case p := <-q.Items:
		return p, true
	case <-ctx.Done():
		return TimedDatagram{}, false
	}
}

// Drain empties any remaining buffered datagrams from the queue.
func (q *TransportQueue) Drain() {
	if q == nil {
		return
	}
	for {
		select {
		case <-q.Items:
		default:
			return
		}
	}
}

// NoteDequeue records how long a datagram waited in the queue.
func (q *TransportQueue) NoteDequeue(p TimedDatagram) {
	q.wait.Observe(time.Since(p.Queued))
}

// NoteWrite records the duration and outcome of a downstream write.
func (q *TransportQueue) NoteWrite(start time.Time, n int, err error) {
	q.write.Observe(time.Since(start))
	if err != nil {
		q.writeErrors.Add(1)
		return
	}
	q.written.Add(uint64(n))
}

// Report prints a JSON metric line if MetricsEnabled is true.
func (q *TransportQueue) Report(side, mode string, final bool) {
	if !MetricsEnabled.Load() {
		return
	}
	v := map[string]any{
		"side":           side,
		"mode":           mode,
		"id":             q.id,
		"at":             time.Now().UTC().Format(time.RFC3339Nano),
		"final":          final,
		"depth":          len(q.Items),
		"capacity":       cap(q.Items),
		"enqueued":       q.enqueued.Load(),
		"bytes":          q.bytes.Load(),
		"full":           q.full.Load(),
		"written_bytes":  q.written.Load(),
		"received_bytes": q.Received.Load(),
		"write_errors":   q.writeErrors.Load(),
		"wait_bins":      q.wait.Snapshot(),
		"write_bins":     q.write.Snapshot(),
	}
	b, _ := json.Marshal(v)
	fmt.Printf("TRANSPORT_METRIC|%s\n", b)
}

// Run periodically emits queue metrics until ctx is cancelled.
func (q *TransportQueue) Run(ctx context.Context, side, mode string) {
	if !MetricsEnabled.Load() {
		return
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			q.Report(side, mode, true)
			return
		case <-t.C:
			q.Report(side, mode, false)
		}
	}
}

// TransportOrder observes visible WireGuard transport headers to detect packet reordering.
// A lower counter proves reordering or duplication, not packet loss; key rotation uses a bounded map.
type TransportOrder struct {
	mu                       sync.Mutex
	highest                  map[uint32]uint64
	packets, late, maxBehind uint64
}

// Observe inspects a WireGuard type-4 transport packet's receiver index and counter.
func (o *TransportOrder) Observe(p []byte) {
	if !MetricsEnabled.Load() || len(p) < 32 || binary.LittleEndian.Uint32(p[:4]) != 4 {
		return
	}
	key := binary.LittleEndian.Uint32(p[4:8])
	seq := binary.LittleEndian.Uint64(p[8:16])
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.highest == nil {
		o.highest = make(map[uint32]uint64)
	}
	high, ok := o.highest[key]
	o.packets++
	if ok && seq < high {
		o.late++
		if high-seq > o.maxBehind {
			o.maxBehind = high - seq
		}
	}
	if !ok || seq > high {
		if !ok && len(o.highest) >= 8 {
			clear(o.highest)
		}
		o.highest[key] = seq
	}
}

// Report prints a JSON packet-order summary if MetricsEnabled is true.
func (o *TransportOrder) Report(side string) {
	if !MetricsEnabled.Load() {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	b, _ := json.Marshal(map[string]any{
		"side":              side,
		"packets":           o.packets,
		"late_or_duplicate": o.late,
		"max_behind":        o.maxBehind,
		"at":                time.Now().UTC().Format(time.RFC3339Nano),
	})
	fmt.Printf("TRANSPORT_ORDER|%s\n", b)
}
