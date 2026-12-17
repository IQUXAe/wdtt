package main

import (
	"context"
	"errors"
	"time"
)

var errWorkerWakeReauthentication = errors.New("worker wake reauthentication")

type wakeProbeTimers struct {
	activeGeneration uint64
	timeoutTimer     *time.Timer
	retryTicker      *time.Ticker
	timeoutCh        <-chan time.Time
	retryCh          <-chan time.Time
}

func (p *wakeProbeTimers) stop() {
	p.activeGeneration = 0
	if p.timeoutTimer != nil {
		if !p.timeoutTimer.Stop() {
			select {
			case <-p.timeoutTimer.C:
			default:
			}
		}
		p.timeoutTimer = nil
	}
	if p.retryTicker != nil {
		p.retryTicker.Stop()
		p.retryTicker = nil
	}
	p.timeoutCh = nil
	p.retryCh = nil
}

func (p *wakeProbeTimers) start(slot *WorkerSlot, writeKeepalive func(time.Time) bool, generation uint64, timeout, retryInterval time.Duration) bool {
	p.stop()
	drainWakeAcks(slot)
	p.activeGeneration = generation
	if !writeKeepalive(time.Now()) {
		return false
	}
	p.timeoutTimer = time.NewTimer(timeout)
	p.timeoutCh = p.timeoutTimer.C
	if retryInterval < timeout {
		p.retryTicker = time.NewTicker(retryInterval)
		p.retryCh = p.retryTicker.C
	}
	return true
}

func drainWakeAcks(slot *WorkerSlot) {
	if slot.WakeAckCh == nil {
		return
	}
	for {
		select {
		case <-slot.WakeAckCh:
		default:
			return
		}
	}
}

func expireWakeProbe(onExpired func(uint64), generation uint64) {
	if generation != 0 && onExpired != nil {
		onExpired(generation)
	}
}

func runWorkerWakeProbeLoop(
	ctx context.Context,
	slot *WorkerSlot,
	writeKeepalive func(time.Time) bool,
	timeout time.Duration,
	retryInterval time.Duration,
	onExpired func(uint64),
) {
	if slot == nil || slot.WakeCh == nil || writeKeepalive == nil {
		return
	}
	if timeout <= 0 {
		timeout = workerWakeProbeTimeout
	}
	if retryInterval <= 0 || retryInterval >= timeout {
		retryInterval = timeout
	}
	var probes wakeProbeTimers
	defer probes.stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-slot.SleepCh:
			// A wake probe is meaningful only while awake; cancel on sleep.
			probes.stop()
			drainWakeAcks(slot)
		case generation := <-slot.WakeCh:
			if generation == 0 || slot.WakeVerifiedGeneration.Load() >= generation {
				continue
			}
			if !slot.KeepaliveReplySeen.Load() || !probes.start(slot, writeKeepalive, generation, timeout, retryInterval) {
				expireWakeProbe(onExpired, generation)
				return
			}
		case generation := <-slot.WakeAckCh:
			if probes.activeGeneration != 0 && generation >= probes.activeGeneration {
				probes.stop()
			}
		case now := <-probes.retryCh:
			if probes.activeGeneration != 0 && !writeKeepalive(now) {
				expireWakeProbe(onExpired, probes.activeGeneration)
				return
			}
		case <-probes.timeoutCh:
			if wakeAckReady(slot, probes.activeGeneration) {
				probes.stop()
				continue
			}
			expireWakeProbe(onExpired, probes.activeGeneration)
			return
		}
	}
}

func wakeAckReady(slot *WorkerSlot, generation uint64) bool {
	if slot.WakeAckCh == nil || generation == 0 {
		return false
	}
	select {
	case acknowledged := <-slot.WakeAckCh:
		return acknowledged >= generation
	default:
		return false
	}
}
