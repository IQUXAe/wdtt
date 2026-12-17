package proto

import (
	"testing"
	"time"
)

func TestPathFeedbackRoundTripAndClamping(t *testing.T) {
	encoded := EncodePathFeedback(PathTierMasque, int64(42*time.Millisecond))
	tier, rtt, ok := DecodePathFeedback(encoded)
	if !ok || tier != PathTierMasque || rtt != int64(42*time.Millisecond) {
		t.Fatalf("decoded = (%d, %v, %v), want (1, 42ms, true)", tier, rtt, ok)
	}

	overflow := EncodePathFeedback(PathTierStream, int64(120*time.Second))
	tier, rtt, ok = DecodePathFeedback(overflow)
	if !ok || tier != PathTierStream || rtt != int64(65535*time.Millisecond) {
		t.Fatalf("clamped = (%d, %v, %v)", tier, rtt, ok)
	}
	if _, _, ok := DecodePathFeedback([]byte{KeepaliveByte}); ok {
		t.Fatal("keepalive byte misclassified as path feedback")
	}
}

func TestSmoothAndWithinFastRTT(t *testing.T) {
	if got := SmoothRTTNs(0, int64(20*time.Millisecond)); got != int64(20*time.Millisecond) {
		t.Fatalf("initial EWMA = %v, want 20ms", time.Duration(got))
	}
	if got := SmoothRTTNs(int64(20*time.Millisecond), int64(60*time.Millisecond)); got != int64(30*time.Millisecond) {
		t.Fatalf("EWMA = %v, want 30ms", time.Duration(got))
	}
	if !WithinFastRTT(int64(34*time.Millisecond), int64(20*time.Millisecond)) {
		t.Fatal("34ms should be within fast slack of 20ms (+15ms)")
	}
	if WithinFastRTT(int64(60*time.Millisecond), int64(20*time.Millisecond)) {
		t.Fatal("60ms must be rejected against 20ms minRTT")
	}
}

func TestAdvanceMultipathRR(t *testing.T) {
	idx, count := 0, 0
	for i := 0; i < 63; i++ {
		AdvanceMultipathRR(&idx, &count, 0, 0, 3, MultipathRelayChunk)
	}
	if idx != 0 || count != 63 {
		t.Fatalf("before boundary: idx=%d count=%d", idx, count)
	}
	AdvanceMultipathRR(&idx, &count, 0, 0, 3, MultipathRelayChunk)
	if idx != 1 || count != 0 {
		t.Fatalf("at boundary: idx=%d count=%d", idx, count)
	}
	AdvanceMultipathRR(&idx, &count, 1, 2, 3, MultipathRelayChunk)
	if idx != 2 || count != 1 {
		t.Fatalf("on spillover: idx=%d count=%d", idx, count)
	}
}
