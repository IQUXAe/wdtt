package main

import (
	"log"
	"sync/atomic"
	"time"

	"wdtt.local/proto"
)

func (d *Dispatcher) needsUserTrafficTimestamp() bool {
	return !d.unansweredUserTrafficHealthDisabled.Load() && d.firstUnansweredUserTxAt.Load() == 0
}

func (d *Dispatcher) noteUserTrafficSent(now time.Time) {
	if d.unansweredUserTrafficHealthDisabled.Load() {
		return
	}
	d.firstUnansweredUserTxAt.CompareAndSwap(0, now.UnixNano())
}

func (d *Dispatcher) noteUserTrafficResponse() bool {
	if d.unansweredUserTrafficHealthDisabled.Load() {
		d.resetUserTrafficHealth()
		return false
	}
	d.firstUnansweredUserTxAt.Store(0)
	return d.stalledUserTraffic.Swap(false)
}

func (d *Dispatcher) setUnansweredUserTrafficHealthEnabled(enabled bool) {
	d.unansweredUserTrafficHealthDisabled.Store(!enabled)
	d.resetUserTrafficHealth()
}

func (d *Dispatcher) resetUserTrafficHealth() {
	d.firstUnansweredUserTxAt.Store(0)
	d.stalledUserTraffic.Store(false)
}

func (d *Dispatcher) noteDeviceSleep() {
	d.deviceSleeping.Store(true)
	d.wakeHealthGraceUntil.Store(0)
	d.resetUserTrafficHealth()

	workers := d.workers.Load()
	if workers == nil {
		return
	}
	for _, worker := range *workers {
		if worker.SleepCh == nil {
			continue
		}
		select {
		case worker.SleepCh <- struct{}{}:
		default:
		}
	}
}

func (d *Dispatcher) noteDeviceWake(now time.Time) uint64 {
	d.resetUserTrafficHealth()
	d.wakeHealthGraceUntil.Store(now.Add(deviceWakeHealthGrace).UnixNano())
	generation := d.wakeGeneration.Add(1)
	d.deviceSleeping.Store(false)

	workers := d.workers.Load()
	if workers == nil {
		d.logWakeStatus(generation)
		return generation
	}
	d.logWakeStatus(generation)
	for _, worker := range *workers {
		if worker.WakeCh == nil {
			continue
		}
		offerLatestGeneration(worker.WakeCh, generation)
	}
	return generation
}

func workerEligibleForWakeGeneration(worker *WorkerSlot, generation uint64, deviceSleeping bool) bool {
	if worker == nil {
		return false
	}
	return generation == 0 || deviceSleeping || worker.WakeVerifiedGeneration.Load() >= generation
}

func (d *Dispatcher) wakeStatus(generation uint64) (ready int, total int) {
	workers := d.workers.Load()
	if workers == nil {
		return 0, 0
	}
	for _, worker := range *workers {
		if worker == nil {
			continue
		}
		total++
		if worker.WakeVerifiedGeneration.Load() >= generation {
			ready++
		}
	}
	return ready, total
}

func (d *Dispatcher) logWakeStatus(generation uint64) {
	if generation == 0 || generation != d.wakeGeneration.Load() || d.deviceSleeping.Load() {
		return
	}
	ready, total := d.wakeStatus(generation)
	log.Printf("[WAKE_STATUS] generation=%d ready=%d total=%d", generation, ready, total)
}

func (d *Dispatcher) acknowledgeWorkerWake(worker *WorkerSlot, generation uint64) {
	if worker == nil || generation == 0 || generation != d.wakeGeneration.Load() || d.deviceSleeping.Load() {
		return
	}
	previous := worker.WakeVerifiedGeneration.Swap(generation)
	offerLatestGeneration(worker.WakeAckCh, generation)
	if previous < generation {
		d.logWakeStatus(generation)
	}
}

func offerLatestGeneration(ch chan uint64, generation uint64) {
	if ch == nil {
		return
	}
	select {
	case ch <- generation:
		return
	default:
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- generation:
	default:
	}
}

func (d *Dispatcher) shouldSuppressTransportHealth(now time.Time) bool {
	if d.deviceSleeping.Load() {
		return true
	}
	graceUntil := d.wakeHealthGraceUntil.Load()
	return graceUntil > 0 && now.UnixNano() < graceUntil
}

func (d *Dispatcher) claimStalledUserTraffic(now time.Time, timeout time.Duration) (time.Duration, bool) {
	if d.unansweredUserTrafficHealthDisabled.Load() {
		return 0, false
	}
	startedAt := d.firstUnansweredUserTxAt.Load()
	if startedAt == 0 {
		return 0, false
	}
	stalledFor := now.Sub(time.Unix(0, startedAt))
	if stalledFor <= timeout || !d.firstUnansweredUserTxAt.CompareAndSwap(startedAt, 0) {
		return 0, false
	}
	d.stalledUserTraffic.Store(true)
	return stalledFor, true
}

func minEligibleWorkerRTT(ws []*WorkerSlot, wakeGen uint64, sleeping bool, maxTier proto.PathTier) int64 {
	var minRTT int64
	for _, w := range ws {
		if !workerEligibleForWakeGeneration(w, wakeGen, sleeping) {
			continue
		}
		if proto.PathTierFromKind(w.pathKind) > maxTier {
			continue
		}
		if rtt := w.LastRTTNs.Load(); rtt > 0 && (minRTT == 0 || rtt < minRTT) {
			minRTT = rtt
		}
	}
	return minRTT
}

func workerWithinFastRTT(w *WorkerSlot, minRTTNs int64) bool {
	return proto.WithinFastRTT(w.LastRTTNs.Load(), minRTTNs)
}

func recordKeepaliveRTT(sentAt *atomic.Int64, slot *WorkerSlot) {
	if sent := sentAt.Load(); sent > 0 && slot != nil {
		rtt := time.Now().UnixNano() - sent
		if updated := proto.SmoothRTTNs(slot.LastRTTNs.Load(), rtt); updated != slot.LastRTTNs.Load() {
			slot.LastRTTNs.Store(updated)
		}
	}
}
