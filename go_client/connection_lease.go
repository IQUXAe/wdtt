package main

import (
	"context"
	"errors"
	"log"
	"time"
)

type connectionLease struct {
	a           *connectionPolicy
	path        connectionPath
	epoch       uint64
	ready       bool
	cancel      context.CancelFunc
	interrupted bool
	finished    bool
	stage       string
	started     time.Time
}

func (l *connectionLease) bind(cancel context.CancelFunc) {
	l.a.mu.Lock()
	defer l.a.mu.Unlock()
	l.cancel = cancel
	if l.interrupted {
		cancel()
	}
}

func (l *connectionLease) setStage(stage string) {
	l.a.mu.Lock()
	defer l.a.mu.Unlock()
	l.stage = stage
}

func (l *connectionLease) accept() bool {
	a := l.a
	a.mu.Lock()
	defer a.mu.Unlock()
	a.resumeAttemptsLocked(time.Now())
	if l.interrupted || l.ready || l.finished || l.epoch != a.epoch {
		return false
	}
	delete(a.probes, l)
	l.ready = true
	a.pending--
	a.active++
	if l.epoch == a.epoch {
		a.readyPaths[l.path.key()]++
		a.readyKinds[l.path.kind()]++
		if a.readyKinds["udp"] > 0 {
			a.preferred = "udp"
		} else {
			a.preferred = l.path.kind()
		}
		if l.path.kind() == "udp" {
			a.udpRetryAfter = time.Time{}
		}
		l.stage = "active"
		a.failures = 0
		a.paused = false
		a.pausedUntil = time.Time{}
		if next := time.Now().Add(connectionStartSpacing); a.next.After(next) {
			a.next = next
		}
		delete(a.excluded, l.path.key())
		log.Printf("[CONNECTION] READY %d %s", a.epoch, l.path.kind())
	}
	a.notifyLocked()
	return true
}

func (l *connectionLease) finish(err error, cancelled bool) {
	a := l.a
	a.mu.Lock()
	defer a.mu.Unlock()
	if l.finished {
		return
	}
	l.finished = true
	delete(a.probes, l)
	if l.ready {
		a.active--
		if l.epoch == a.epoch {
			a.readyPaths[l.path.key()]--
			a.readyKinds[l.path.kind()]--
			if a.readyKinds[a.preferred] == 0 {
				for _, kind := range []string{"udp", "tls", "tls-front", "tcp", "h2", "h3"} {
					if a.readyKinds[kind] > 0 {
						a.preferred = kind
						break
					}
				}
			}
		}
	} else {
		a.pending--
	}
	if l.epoch == a.epoch && !cancelled && !l.interrupted && !a.sleeping && !a.blocked {
		if errors.Is(err, errWorkerWakeReauthentication) {
			a.notifyLocked()
			return
		}
		log.Printf("[CONNECTION] FAILED %d %s %s %s %d", a.epoch, l.path.kind(), l.stage, connectionFailureReason(err), time.Since(l.started).Milliseconds())
		l.recordFailureLocked(err)
	}
	a.notifyLocked()
}

func (l *connectionLease) recordFailureLocked(err error) {
	a := l.a
	if connectionPathFailure(err) {
		if l.path.kind() == "udp" || l.path.kind() == "h3" {
			if a.readyKinds["udp"]+a.readyKinds["h3"] == 0 {
				log.Printf("[CONNECTION] UDP_RETRY %d", a.epoch)
			} else {
				log.Printf("[CONNECTION] UDP_PARTIAL %d", a.epoch)
			}
		}
		if !l.ready {
			a.failures++
		}
		if a.readyPaths[l.path.key()] == 0 {
			a.excluded[l.path.key()] = time.Now().Add(90 * time.Second)
		}
		if !l.ready && a.failures >= connectionAttemptBudget {
			a.next = time.Now().Add(90 * time.Second)
		}
		return
	}
	if !l.ready {
		a.failures++
		a.next = time.Now().Add(20 * time.Second)
	}
}
