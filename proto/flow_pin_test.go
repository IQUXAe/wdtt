package proto

import (
	"testing"
	"time"
)

func TestFlowPinTableKeepsStableFastWorkerAndMigratesOnLoss(t *testing.T) {
	table := NewFlowPinTable()
	now := time.Now().UnixNano()
	candidates := []WorkerMetrics{
		{Slot: 1, Tier: PathTierUDP, RTTNs: int64(20 * time.Millisecond), LossPermille: 0, QueueDepth: 2, SoftLimit: 64},
		{Slot: 2, Tier: PathTierUDP, RTTNs: int64(25 * time.Millisecond), LossPermille: 0, QueueDepth: 0, SoftLimit: 64},
		{Slot: 3, Tier: PathTierStream, RTTNs: int64(18 * time.Millisecond), LossPermille: 0, QueueDepth: 0, SoftLimit: 64},
	}

	p1, b1 := SelectPinnedWorker(12345, candidates, table, now)
	if p1 != 1 || b1 != 0 {
		t.Fatalf("initial pick = (%d, %d), want primary=1 backup=0", p1, b1)
	}
	// Even if slot 1 now has lower queue, flow 12345 stays pinned to slot 2 to prevent reordering.
	candidates[1].QueueDepth = 10
	p2, _ := SelectPinnedWorker(12345, candidates, table, now+int64(time.Second))
	if candidates[p2].Slot != 2 {
		t.Fatalf("flow unpinned unexpectedly to slot %d", candidates[p2].Slot)
	}
	// If slot 2 starts losing >5% packets, flow migrates cleanly to slot 1 (never stream slot 3).
	candidates[1].LossPermille = 80
	p3, _ := SelectPinnedWorker(12345, candidates, table, now+int64(2*time.Second))
	if candidates[p3].Slot != 1 {
		t.Fatalf("expected migration to healthy UDP slot 1, got slot %d", candidates[p3].Slot)
	}
}
