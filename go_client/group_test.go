package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStartPacerSchedulesMaximumPowerWithoutBurst(t *testing.T) {
	const workerCount = 108
	base := time.Unix(1_700_000_000, 0)
	interval := workerStartInterval(false)
	pacer := newStartPacer(interval)

	for worker := 0; worker < workerCount; worker++ {
		got := pacer.reserve(base)
		want := base.Add(time.Duration(worker) * interval)
		if !got.Equal(want) {
			t.Fatalf("worker %d scheduled at %v, want %v", worker+1, got, want)
		}
	}
}

func TestStartPacerDoesNotCatchUpWithBurstAfterIdle(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	interval := workerStartInterval(false)
	pacer := newStartPacer(interval)
	if got := pacer.reserve(base); !got.Equal(base) {
		t.Fatalf("first start = %v, want immediate", got)
	}

	afterIdle := base.Add(10 * time.Second)
	if got := pacer.reserve(afterIdle); !got.Equal(afterIdle) {
		t.Fatalf("first start after idle = %v, want %v", got, afterIdle)
	}
	if got := pacer.reserve(afterIdle); !got.Equal(afterIdle.Add(interval)) {
		t.Fatalf("second start after idle = %v, want paced start", got)
	}
}

func TestWorkerStartIntervalRespectsRtNetwork(t *testing.T) {
	if got := workerStartInterval(false); got != 150*time.Millisecond {
		t.Fatalf("regular interval = %v, want 150ms", got)
	}
	if got := workerStartInterval(true); got != 125*time.Millisecond {
		t.Fatalf("RT-network interval = %v, want 125ms", got)
	}
}

func TestStartPacerWaitHonorsCancellation(t *testing.T) {
	pacer := newStartPacer(time.Hour)
	if err := pacer.wait(context.Background()); err != nil {
		t.Fatalf("first immediate start failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if err := pacer.wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("cancelled wait took %v", elapsed)
	}
}

func TestCredentialRequestGateSerializesMaximumPowerRequests(t *testing.T) {
	const requestCount = 108 / workersPerGroup
	gate := newCredentialRequestGate(0)
	start := make(chan struct{})
	var active atomic.Int32
	var maximum atomic.Int32
	var wg sync.WaitGroup

	for requestID := 0; requestID < requestCount; requestID++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			result := gate.fetch(context.Background(), func() (string, string, []string, error) {
				current := active.Add(1)
				for {
					observed := maximum.Load()
					if current <= observed || maximum.CompareAndSwap(observed, current) {
						break
					}
				}
				time.Sleep(time.Millisecond)
				active.Add(-1)
				return "user", "pass", []string{"turn:example.test:3478"}, nil
			})
			if result.err != nil {
				t.Errorf("credential request failed: %v", result.err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := maximum.Load(); got != 1 {
		t.Fatalf("maximum concurrent credential requests = %d, want 1", got)
	}
}

func TestCredentialRequestGateWaitHonorsCancellation(t *testing.T) {
	gate := newCredentialRequestGate(0)
	requestStarted := make(chan struct{})
	releaseRequest := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		gate.fetch(context.Background(), func() (string, string, []string, error) {
			close(requestStarted)
			<-releaseRequest
			return "", "", nil, nil
		})
	}()
	<-requestStarted

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := gate.fetch(ctx, func() (string, string, []string, error) {
		t.Fatal("cancelled request must not execute")
		return "", "", nil, nil
	})
	if !errors.Is(result.err, context.Canceled) {
		t.Fatalf("cancelled credential wait error = %v, want context.Canceled", result.err)
	}
	close(releaseRequest)
	<-done
}

func TestTerminalGroupCredentialErrors(t *testing.T) {
	if !isTerminalGroupCredentialError(errors.New("FATAL_AUTH")) {
		t.Fatal("FATAL_AUTH must be terminal")
	}
	if !isTerminalGroupCredentialError(&teamsFailure{Stage: "guest", Code: "RESPONSE"}) {
		t.Fatal("non-retryable teams failure must be terminal")
	}
	if isTerminalGroupCredentialError(&teamsFailure{Stage: "request", Code: "LIMIT"}) {
		t.Fatal("retryable teams limit failure must not be terminal")
	}
}

func TestWorkerPolicyRetryDelayIsBounded(t *testing.T) {
	if got := workerPolicyRetryDelay(1); got != 5*time.Second {
		t.Fatalf("first policy retry delay = %v", got)
	}
	if got := workerPolicyRetryDelay(100); got != 15*time.Second {
		t.Fatalf("maximum policy retry delay = %v", got)
	}
}

func TestGroupCredentialsStateRejectsStaleReplacement(t *testing.T) {
	state := newGroupCredentialsState(Credentials{
		User:     "first-user",
		Pass:     "first-pass",
		TurnURLs: []string{"turn:first.example:3478"},
	})

	first, revision := state.snapshot()
	first.TurnURLs[0] = "mutated-outside-state"
	unchanged, unchangedRevision := state.snapshot()
	if unchanged.TurnURLs[0] != "turn:first.example:3478" {
		t.Fatal("snapshot must not expose the stored TURN URL slice")
	}
	if unchangedRevision != revision {
		t.Fatalf("initial revision changed: got %d, want %d", unchangedRevision, revision)
	}

	if !state.replaceIfCurrent(revision, Credentials{
		User:     "fresh-user",
		Pass:     "fresh-pass",
		TurnURLs: []string{"turn:fresh.example:3478"},
	}) {
		t.Fatal("current credential revision was not replaced")
	}
	if state.replaceIfCurrent(revision, first) {
		t.Fatal("a stale worker replaced newer credentials")
	}
	fresh, freshRevision := state.snapshot()
	if fresh.User != "fresh-user" || freshRevision != revision+1 {
		t.Fatalf("fresh credentials = %#v at revision %d", fresh, freshRevision)
	}
}

func TestCredentialRefreshRetryUsesShortBoundedJitter(t *testing.T) {
	for _, result := range []credentialRefreshResult{
		credentialRefreshApplied,
		credentialRefreshSuperseded,
	} {
		for workerIndex := 0; workerIndex < workersPerGroup; workerIndex++ {
			minimum := refreshedCredsRetryMin + time.Duration(workerIndex)*refreshedCredsRetrySlot
			maximum := minimum + refreshedCredsRetryJitterMax
			for attempt := 0; attempt < 100; attempt++ {
				delay := workerRetryDelayAfterCredentialRefresh(errors.New("TURN auth"), result, workerIndex)
				if delay < minimum || delay > maximum {
					t.Fatalf("worker %d short retry delay %v outside %v..%v", workerIndex, delay, minimum, maximum)
				}
			}
		}
	}

	delay := workerRetryDelayAfterCredentialRefresh(errors.New("TURN timeout"), credentialRefreshNone, 8)
	if delay < defaultWorkerRetryMin || delay > defaultWorkerRetryMax {
		t.Fatalf("ordinary retry delay %v outside %v..%v", delay, defaultWorkerRetryMin, defaultWorkerRetryMax)
	}
}

func TestTURNCapacityRetryBackoffIsBounded(t *testing.T) {
	want := []time.Duration{
		3 * time.Second,
		6 * time.Second,
		12 * time.Second,
		20 * time.Second,
		20 * time.Second,
	}
	for index, expected := range want {
		if got := turnCapacityRetryDelay(index + 1); got != expected {
			t.Fatalf("round %d delay = %v, want %v", index+1, got, expected)
		}
	}
}

func TestCredentialRevisionsStayIndependentAtMaximumPower(t *testing.T) {
	const groupCount = 108 / workersPerGroup
	states := make([]*groupCredentialsState, groupCount)
	for group := range states {
		states[group] = newGroupCredentialsState(Credentials{
			User:     "initial",
			TurnURLs: []string{"turn:initial.example:3478"},
		})
	}

	var wg sync.WaitGroup
	wins := make([]int, groupCount)
	var winsMu sync.Mutex
	for group, state := range states {
		_, revision := state.snapshot()
		for worker := 0; worker < workersPerGroup; worker++ {
			wg.Add(1)
			go func(group, worker int, state *groupCredentialsState, revision uint64) {
				defer wg.Done()
				if state.replaceIfCurrent(revision, Credentials{
					User:     "fresh",
					TurnURLs: []string{"turn:fresh.example:3478"},
				}) {
					winsMu.Lock()
					wins[group]++
					winsMu.Unlock()
				}
			}(group, worker, state, revision)
		}
	}
	wg.Wait()

	for group, state := range states {
		if wins[group] != 1 {
			t.Fatalf("group %d accepted %d replacements, want exactly one", group, wins[group])
		}
		credentials, revision := state.snapshot()
		if credentials.User != "fresh" || revision != 2 {
			t.Fatalf("group %d credentials = %#v at revision %d", group, credentials, revision)
		}
	}
}

func TestTURNCapacityDoesNotInvalidateCredentials(t *testing.T) {
	for _, message := range []string{"TURN квота: error 486", "TURN Allocate: error 508", "allocation quota reached"} {
		err := errors.New(message)
		if !isTURNCapacityError(err) {
			t.Fatalf("%q must be classified as endpoint capacity", message)
		}
		if isCredentialTURNError(err) {
			t.Fatalf("%q must not invalidate VK credentials", message)
		}
	}

	for _, message := range []string{"TURN Allocate: error 401 Unauthorized", "invalid credential", "stale nonce", "allocation mismatch"} {
		err := errors.New(message)
		if !isCredentialTURNError(err) {
			t.Fatalf("%q must refresh credentials", message)
		}
		if isTURNCapacityError(err) {
			t.Fatalf("%q must not be classified as endpoint capacity", message)
		}
	}
}

func TestWrapHandshakeRetryUsesShortDedicatedWindow(t *testing.T) {
	minDelay, maxDelay := workerRetryDelayBounds(
		errors.New("WRAP_AUTH_TIMEOUT: отдельный DTLS-канал не ответил вовремя"),
	)
	if minDelay != time.Second || maxDelay != 3*time.Second {
		t.Fatalf("WRAP retry bounds = %v..%v, want 1s..3s", minDelay, maxDelay)
	}

	minDelay, maxDelay = workerRetryDelayBounds(errors.New("TURN Allocate timeout"))
	if minDelay != 5*time.Second || maxDelay != 15*time.Second {
		t.Fatalf("regular retry bounds = %v..%v, want 5s..15s", minDelay, maxDelay)
	}
}

func TestWrapHandshakeTimeoutAllowsFourFlightsBeforeFastRetry(t *testing.T) {
	if got := dtlsHandshakeTimeout(true); got != 8*time.Second {
		t.Fatalf("WRAP handshake timeout = %v, want 8s", got)
	}
	if got := dtlsHandshakeTimeout(false); got != 20*time.Second {
		t.Fatalf("regular handshake timeout = %v, want 20s", got)
	}
}

func TestTurnCandidateRotationIsLimitedToPostAllocateHandshakeFailures(t *testing.T) {
	for _, err := range []error{
		errors.New("WRAP_AUTH_TIMEOUT: отдельный DTLS-канал не ответил вовремя"),
		errors.New("DTLS хендшейк до VPS example.test:56000 не прошёл: timeout"),
	} {
		if !shouldRotateTurnCandidateAfterSessionError(err) {
			t.Fatalf("expected TURN candidate rotation for %q", err)
		}
	}

	for _, err := range []error{
		nil,
		errors.New("TURN Allocate: error 508 Insufficient Capacity"),
		errors.New("401 Unauthorized"),
		errors.New("use of closed network connection"),
	} {
		if shouldRotateTurnCandidateAfterSessionError(err) {
			t.Fatalf("unexpected TURN candidate rotation for %v", err)
		}
	}
}

func TestConfigFirstStartGateBlocksEveryWorkerExceptTheConfigWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	regular := newConfigFirstStartGate(false)
	if err := regular.wait(ctx, false); err != nil {
		t.Fatalf("regular start path was blocked: %v", err)
	}

	managed := newConfigFirstStartGate(true)
	if err := managed.wait(ctx, true); err != nil {
		t.Fatalf("config worker was blocked: %v", err)
	}

	waitDone := make(chan error, 2)
	for range 2 {
		go func() {
			waitDone <- managed.wait(ctx, false)
		}()
	}
	select {
	case err := <-waitDone:
		t.Fatalf("another worker passed before GETCONF: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	managed.release()
	for range 2 {
		select {
		case err := <-waitDone:
			if err != nil {
				t.Fatalf("worker failed after GETCONF: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("worker did not start after GETCONF")
		}
	}
}
