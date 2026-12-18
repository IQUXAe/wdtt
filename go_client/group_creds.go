package main

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"strings"
	"sync"
	"time"

	"cake-net/proto"
)

const (
	workersPerGroup              = 9
	maxClientWorkers             = 108
	defaultWorkerRetryMin        = 5 * time.Second
	defaultWorkerRetryMax        = 15 * time.Second
	wrapHandshakeRetryMin        = 1 * time.Second
	wrapHandshakeRetryMax        = 3 * time.Second
	refreshedCredsRetryMin       = 500 * time.Millisecond
	refreshedCredsRetrySlot      = 250 * time.Millisecond
	refreshedCredsRetryJitterMax = 250 * time.Millisecond
	turnCapacityRetrySlot        = 250 * time.Millisecond
	credentialRequestCooldown    = 100 * time.Millisecond
)

func workerStartInterval(turnStreamFirst bool) time.Duration {
	if turnStreamFirst {
		return 125 * time.Millisecond
	}
	return 150 * time.Millisecond
}

// startPacer spreads initial connections across a shared timeline so groups
// do not trigger a burst of simultaneous TURN allocations.
type startPacer struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
}

func newStartPacer(interval time.Duration) *startPacer {
	if interval < 0 {
		interval = 0
	}
	return &startPacer{interval: interval}
}

func (p *startPacer) reserve(now time.Time) time.Time {
	if p == nil {
		return now
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	scheduled := now
	if p.next.After(scheduled) {
		scheduled = p.next
	}
	p.next = scheduled.Add(p.interval)
	return scheduled
}

func (p *startPacer) wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	scheduled := p.reserve(time.Now())
	delay := time.Until(scheduled)
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

type credentialFetchResult struct {
	user     string
	pass     string
	turnURLs []string
	err      error
}

// credentialRequestGate serializes VK Teams credential requests with a short
// cooldown to protect against startup flood control.
type credentialRequestGate struct {
	token    chan struct{}
	cooldown time.Duration
}

func newCredentialRequestGate(cooldown time.Duration) *credentialRequestGate {
	if cooldown < 0 {
		cooldown = 0
	}
	gate := &credentialRequestGate{
		token:    make(chan struct{}, 1),
		cooldown: cooldown,
	}
	gate.token <- struct{}{}
	return gate
}

func (g *credentialRequestGate) fetch(
	ctx context.Context,
	request func() (string, string, []string, error),
) credentialFetchResult {
	if g == nil {
		user, pass, turnURLs, err := request()
		return credentialFetchResult{user: user, pass: pass, turnURLs: turnURLs, err: err}
	}
	select {
	case <-g.token:
	case <-ctx.Done():
		return credentialFetchResult{err: ctx.Err()}
	}
	defer func() { g.token <- struct{}{} }()

	user, pass, turnURLs, err := request()
	if g.cooldown > 0 && ctx.Err() == nil {
		timer := time.NewTimer(g.cooldown)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
	return credentialFetchResult{user: user, pass: pass, turnURLs: turnURLs, err: err}
}

type credentialRefreshResult uint8

const (
	credentialRefreshNone credentialRefreshResult = iota
	credentialRefreshApplied
	credentialRefreshSuperseded
)

type groupCredentialsState struct {
	mu       sync.RWMutex
	value    Credentials
	revision uint64
}

func newGroupCredentialsState(value Credentials) *groupCredentialsState {
	value.TurnURLs = cloneStringSlice(value.TurnURLs)
	return &groupCredentialsState{value: value, revision: 1}
}

func (state *groupCredentialsState) snapshot() (Credentials, uint64) {
	state.mu.RLock()
	defer state.mu.RUnlock()
	value := state.value
	value.TurnURLs = cloneStringSlice(value.TurnURLs)
	return value, state.revision
}

func (state *groupCredentialsState) isCurrent(revision uint64) bool {
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.revision == revision
}

func (state *groupCredentialsState) replaceIfCurrent(revision uint64, value Credentials) bool {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.revision != revision {
		return false
	}
	value.TurnURLs = cloneStringSlice(value.TurnURLs)
	state.value = value
	state.revision++
	return true
}

func workerRetryDelayBounds(err error) (time.Duration, time.Duration) {
	if err != nil && strings.Contains(strings.ToUpper(err.Error()), "WRAP_AUTH_TIMEOUT") {
		return wrapHandshakeRetryMin, wrapHandshakeRetryMax
	}
	return defaultWorkerRetryMin, defaultWorkerRetryMax
}

func workerRetryDelay(err error) time.Duration {
	minDelay, maxDelay := workerRetryDelayBounds(err)
	steps := int((maxDelay-minDelay)/time.Second) + 1
	return minDelay + time.Duration(rand.Intn(steps))*time.Second
}

func workerRetryDelayAfterCredentialRefresh(err error, result credentialRefreshResult, workerIndex int) time.Duration {
	if result != credentialRefreshApplied && result != credentialRefreshSuperseded {
		return workerRetryDelay(err)
	}
	if workerIndex < 0 {
		workerIndex = 0
	}
	slot := workerIndex % workersPerGroup
	jitter := time.Duration(rand.Int63n(int64(refreshedCredsRetryJitterMax) + 1))
	return refreshedCredsRetryMin + time.Duration(slot)*refreshedCredsRetrySlot + jitter
}

func shouldRotateTurnCandidateAfterSessionError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToUpper(err.Error()), "WRAP_AUTH_TIMEOUT")
}

func isTerminalGroupCredentialError(err error) bool {
	if err == nil {
		return false
	}
	var teams *teamsFailure
	if errors.As(err, &teams) {
		return !teamsCanRetry(err)
	}
	return strings.Contains(strings.ToUpper(err.Error()), "FATAL_AUTH")
}

func groupCredentialRetryDelay() time.Duration {
	return time.Duration(20+rand.Intn(21)) * time.Second
}

type TurnParams struct {
	Auto        *connectionPolicy
	NoUDP       bool
	Experiment  string
	Host        string
	Port        string
	TLSFrontSNI string
	Masque      *warpMasqueManager
	WrapKey     []byte
	Profile     proto.ClientProfile
	RefreshPeer func(context.Context) (*net.UDPAddr, error)
}

type Credentials struct {
	User     string
	Pass     string
	TurnURLs []string
}
