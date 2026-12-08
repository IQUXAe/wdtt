package main

import (
	"context"
	"errors"
	"time"
)

var errWorkerWakeReauthentication = errors.New("worker wake reauthentication")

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

	var activeGeneration uint64
	var timeoutTimer *time.Timer
	var retryTicker *time.Ticker
	var timeoutCh <-chan time.Time
	var retryCh <-chan time.Time
	stopProbe := func() {
		activeGeneration = 0
		if timeoutTimer != nil {
			if !timeoutTimer.Stop() {
				select {
				case <-timeoutTimer.C:
				default:
				}
			}
			timeoutTimer = nil
		}
		if retryTicker != nil {
			retryTicker.Stop()
			retryTicker = nil
		}
		timeoutCh = nil
		retryCh = nil
	}
	drainAcks := func() {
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
	startProbe := func(generation uint64) bool {
		stopProbe()
		drainAcks()
		activeGeneration = generation
		if !writeKeepalive(time.Now()) {
			return false
		}
		timeoutTimer = time.NewTimer(timeout)
		timeoutCh = timeoutTimer.C
		if retryInterval < timeout {
			retryTicker = time.NewTicker(retryInterval)
			retryCh = retryTicker.C
		}
		return true
	}

	defer stopProbe()
	for {
		select {
		case <-ctx.Done():
			return
		case <-slot.SleepCh:
			// A wake probe is meaningful only while the device remains awake.
			// Cancelling it here prevents an intentional second sleep from being
			// misclassified as a dead transport path.
			stopProbe()
			drainAcks()
		case generation := <-slot.WakeCh:
			if generation == 0 || slot.WakeVerifiedGeneration.Load() >= generation {
				continue
			}
			if !slot.KeepaliveReplySeen.Load() {
				// Without an observed pong, an idle old server cannot prove this
				// socket on wake. Reauthenticate just this worker; the new GETCONF
				// response verifies its replacement without a keepalive deadlock.
				if onExpired != nil {
					onExpired(generation)
				}
				return
			}
			if !startProbe(generation) {
				if onExpired != nil {
					onExpired(generation)
				}
				return
			}
		case generation := <-slot.WakeAckCh:
			if activeGeneration != 0 && generation >= activeGeneration {
				stopProbe()
			}
		case now := <-retryCh:
			if activeGeneration != 0 && !writeKeepalive(now) {
				generation := activeGeneration
				if onExpired != nil {
					onExpired(generation)
				}
				return
			}
		case <-timeoutCh:
			generation := activeGeneration
			// If the final pong and the timeout became ready together, prefer the
			// pong. Otherwise select could randomly discard a transport that did
			// answer within the probe window.
			if slot.WakeAckCh != nil {
				select {
				case acknowledged := <-slot.WakeAckCh:
					if generation != 0 && acknowledged >= generation {
						stopProbe()
						continue
					}
				default:
				}
			}
			if generation != 0 && onExpired != nil {
				onExpired(generation)
			}
			return
		}
	}
}
