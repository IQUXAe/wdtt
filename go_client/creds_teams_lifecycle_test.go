package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestTeamsResponseUsesProtocolSpecificSuccessCodes(t *testing.T) {
	for _, test := range []struct {
		name, reply, want string
	}{
		{"rapi success", `{"status":{"code":20000},"results":{"token":"fixture"}}`, ""},
		{"wim success", `{"response":{"statusCode":200,"data":{"aimsid":"fixture"}}}`, ""},
		{"nested wim success", `{"response":{"status":{"code":200}}}`, ""},
		{"calls success", `{"session_key":"fixture"}`, ""},
		{"rapi failure with payload", `{"status":{"code":40001},"results":{"token":"fixture"}}`, "API_40001"},
		{"wim failure", `{"response":{"statusCode":401}}`, "API_401"},
		{"nested wim failure", `{"response":{"status":{"code":401}}}`, "API_401"},
		{"calls failure", `{"error_code":1107}`, "API_1107"},
		{"error takes precedence", `{"error_code":4,"status":{"code":20000}}`, "API_4"},
		{"wim code is not rapi success", `{"status":{"code":200}}`, "API_200"},
		{"rapi code is not wim success", `{"response":{"statusCode":20000}}`, "API_20000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reply map[string]json.RawMessage
			if err := json.Unmarshal([]byte(test.reply), &reply); err != nil {
				t.Fatal(err)
			}
			err := teamsResponseError(reply)
			if test.want == "" {
				if err != nil {
					t.Fatalf("success rejected: %v", err)
				}
			} else {
				requireTeamsCode(t, err, test.want)
			}
		})
	}
}

func TestTeamsRetryClassificationDoesNotReplayUncertainCreation(t *testing.T) {
	for _, stage := range []string{"guest", "call", "turn", "session", "token", "login"} {
		for _, code := range []string{"NETWORK", "RESPONSE", "HTTP_503", "LIMIT", "API_2", "API_8", "API_11", "API_4", "API_401", "API_1107", "RETRY_REQUIRED"} {
			t.Run(stage+"/"+code, func(t *testing.T) {
				err := &teamsFailure{stage, code}
				want := code == "LIMIT" || ((stage == "call" || stage == "login") && (code == "API_2" || code == "API_8" || code == "API_11")) ||
					((stage == "session" || stage == "token" || stage == "login") && (code == "NETWORK" || code == "RESPONSE" || code == "HTTP_503"))
				if teamsCanRetry(err) != want || isTerminalGroupCredentialError(err) == want {
					t.Fatalf("classification: %s retry=%v", err, teamsCanRetry(err))
				}
			})
		}
	}
}

func TestTeamsReadRecoveryHonorsCooldownAcrossRestart(t *testing.T) {
	p, f := newTeamsFixture(t)
	f.fail, f.failErr = "rapi/okcalls/getAuthToken", &teamsFailure{"request", "HTTP_503"}
	_, err := p.fetch(context.Background(), 1)
	requireTeamsCode(t, err, "HTTP_503")
	before := len(f.requests)
	f.fail = ""
	_, err = reopenTeams(t, p, f, false).fetch(context.Background(), 1)
	requireTeamsCode(t, err, "HTTP_503")
	if len(f.requests) != before {
		t.Fatal("cooldown lost on restart")
	}
	waits := 0
	result := retryTeamsCredentials(context.Background(), func() credentialFetchResult {
		c, err := p.fetch(context.Background(), 1)
		return credentialFetchResult{user: c.Username, err: err}
	}, func(_ context.Context, wait time.Duration) error { waits++; f.shift(wait + time.Second); return nil })
	if result.err != nil || result.user == "" || waits != 1 || f.guestWrites != 1 || f.callWrites != 1 {
		t.Fatalf("recovery=%v waits=%d guest=%d calls=%d", result.err, waits, f.guestWrites, f.callWrites)
	}
}

func TestTeamsAcknowledgedFloodWaitDoesNotCreateAnotherGuest(t *testing.T) {
	p, f := newTeamsFixture(t)
	f.fail, f.failErr = "vchat.startConversation", &teamsDeferredFailure{&teamsFailure{"calls", "API_8"}, 95 * time.Second}
	_, err := p.fetch(context.Background(), 1)
	requireTeamsCode(t, err, "API_8")
	if teamsRetryDelay(err) != 95*time.Second {
		t.Fatal("provider wait dropped by stage mapping")
	}
	f.fail = ""
	f.shift(time.Minute)
	_, err = reopenTeams(t, p, f, false).fetch(context.Background(), 1)
	requireTeamsCode(t, err, "API_8")
	if f.callWrites != 1 {
		t.Fatal("provider wait ignored")
	}
	f.shift(time.Minute)
	if _, err = reopenTeams(t, p, f, false).fetch(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if f.guestWrites != 1 || f.callWrites != 2 {
		t.Fatal("did not resume acknowledged failed call with same guest")
	}
}

func TestTeamsHTTPFailureDuringCreationRequiresExplicitRetry(t *testing.T) {
	for _, stage := range []string{"rapi/auth/guest", "vchat.startConversation"} {
		t.Run(stage, func(t *testing.T) {
			p, f := newTeamsFixture(t)
			f.fail, f.failErr = stage, &teamsFailure{"request", "HTTP_503"}
			_, err := p.fetch(context.Background(), 1)
			if teamsCanRetry(err) {
				t.Fatal("unknown write retry allowed")
			}
			before := len(f.requests)
			f.fail = ""
			f.shift(2 * time.Minute)
			_, err = reopenTeams(t, p, f, false).fetch(context.Background(), 1)
			requireTeamsCode(t, err, "RETRY_REQUIRED")
			if len(f.requests) != before {
				t.Fatal("uncertain creation replayed")
			}
			if _, err = reopenTeams(t, p, f, true).fetch(context.Background(), 1); err != nil {
				t.Fatal("manual recovery unavailable", err)
			}
		})
	}
}

func TestTeamsRetryCancellationDoesNotDispatchAnotherRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	result := retryTeamsCredentials(ctx, func() credentialFetchResult {
		calls++
		return credentialFetchResult{err: &teamsFailure{"token", "NETWORK"}}
	}, func(ctx context.Context, delay time.Duration) error { cancel(); return waitTeamsRetry(ctx, delay) })
	if !errors.Is(result.err, context.Canceled) || calls != 1 {
		t.Fatalf("cancel: %v requests=%d", result.err, calls)
	}
}

func TestTeamsTURNRejectionReplacesOnlyMatchingGroupGeneration(t *testing.T) {
	p, f := newTeamsFixture(t)
	first, err := p.fetch(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := p.fetch(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	err = p.rejectCredentials(context.Background(), 1, first.Username, first.Password)
	requireTeamsCode(t, err, "LIMIT")
	f.shift(2 * time.Minute)
	if err = p.rejectCredentials(context.Background(), 1, first.Username, first.Password); err != nil {
		t.Fatal(err)
	}
	next, err := p.fetch(context.Background(), 1)
	if err != nil || next.Username == first.Username {
		t.Fatal("rejected credentials reused", err)
	}
	if err = p.rejectCredentials(context.Background(), 1, first.Username, first.Password); err != nil {
		t.Fatal(err)
	}
	current, err := p.fetch(context.Background(), 1)
	if err != nil || current.Username != next.Username {
		t.Fatal("late rejection discarded new generation", err)
	}
	retained, err := p.fetch(context.Background(), 2)
	if err != nil || retained.Username != other.Username || f.guestWrites != 3 || f.callWrites != 3 {
		t.Fatal("unaffected group was reset", err)
	}
}

func TestTeamsTURNNonCredentialErrorsDoNotRenewGuest(t *testing.T) {
	for _, message := range []string{"error 438: Stale Nonce", "error 437: Allocation Mismatch", "error 486: Allocation Quota Reached", "error 508: Insufficient Capacity", "TURN Allocate attribute not found", "network timeout", "DTLS handshake timeout"} {
		if teamsTURNRequiresRenewal(errors.New(message)) {
			t.Errorf("unnecessary guest creation for %s", message)
		}
	}
	for _, message := range []string{"TURN Allocate error 401: Unauthorized", "invalid credential", "TURN Allocate auth failed"} {
		if !teamsTURNRequiresRenewal(errors.New(message)) {
			t.Errorf("missed credential refusal %s", message)
		}
	}
}

func TestTeamsLifecycleReusesCacheAndRespectsSleepOfflineGates(t *testing.T) {
	for _, scenario := range []struct {
		name, pause, resume string
		blocked             bool
	}{
		{"balanced sleep", "DEVICE_SLEEP", "DEVICE_WAKE", true},
		{"hold connection", "DEVICE_SLEEP_HOLD", "DEVICE_WAKE", false},
		{"battery pause", "PAUSE", "RESUME", true},
		{"network outage or call suspension", "CONNECTION_OFFLINE", "CONNECTION_ONLINE", true},
		{"network handover", "CONNECTION_NETWORK", "CONNECTION_RECOVERED", false},
		{"screen-off startup", "DEVICE_SLEEP_STARTUP", "DEVICE_WAKE", false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			p, f := newTeamsFixture(t)
			first, err := p.fetch(context.Background(), 1)
			if err != nil {
				t.Fatal(err)
			}
			policy := newConnectionPolicy("", false)
			policy.command(scenario.pause)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
			err = policy.waitAvailable(ctx)
			cancel()
			if (err != nil) != scenario.blocked {
				t.Fatalf("unexpected availability: %v", err)
			}
			if len(f.requests) != 5 {
				t.Fatal("lifecycle command dispatched a request")
			}
			policy.command(scenario.resume)
			if err = policy.waitAvailable(context.Background()); err != nil {
				t.Fatal(err)
			}
			// Also models trusted Wi-Fi/service recovery: reopen with automatic
			// recovery permissions, retaining the per-profile encrypted store.
			cached, err := reopenTeams(t, p, f, false).fetch(context.Background(), 1)
			if err != nil || cached.Username != first.Username || len(f.requests) != 5 {
				t.Fatal("lifecycle recovery replaced valid guest", err)
			}
		})
	}
}

func TestTeamsProviderWaitHints(t *testing.T) {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		value string
		want  time.Duration
	}{
		{"125", 125 * time.Second}, {now.Add(3 * time.Minute).Format(http.TimeFormat), 3 * time.Minute},
		{"invalid", time.Minute}, {"-1", time.Minute},
	} {
		if got := teamsRetryAfter(test.value, now); got != test.want {
			t.Errorf("Retry-After %s: %v", test.value, got)
		}
	}
	err := teamsResponseError(teamsJSON(map[string]any{"error_code": 8, "wait_millis": 95000}))
	if teamsRetryDelay(teamsStageError("call", err)) != 95*time.Second {
		t.Fatal("API wait_millis lost")
	}
}

func TestTeamsExpiredCallsSessionReauthenticatesOnceWithoutNewGuest(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		t.Run(strconv.FormatBool(persistent), func(t *testing.T) {
			p, f := newTeamsFixture(t)
			post := p.post
			refusals := 0
			p.post = func(ctx context.Context, target, contentType string, body []byte, aim string) (map[string]json.RawMessage, time.Time, error) {
				r, date, err := post(ctx, target, contentType, body, aim)
				form, _ := url.ParseQuery(string(body))
				if form.Get("method") == "vchat.startConversation" && (persistent || refusals == 0) {
					refusals++
					return nil, date, &teamsFailure{"calls", "API_102"}
				}
				return r, date, err
			}
			_, err := p.fetch(context.Background(), 1)
			if persistent {
				requireTeamsCode(t, err, "API_102")
			} else if err != nil {
				t.Fatal(err)
			}
			if f.guestWrites != 1 || f.callWrites != 2 {
				t.Fatalf("unbounded session recovery: guest=%d calls=%d", f.guestWrites, f.callWrites)
			}
			logins := 0
			for _, stage := range f.requests {
				if stage == "auth.anonymLogin" {
					logins++
				}
			}
			if logins != 2 {
				t.Fatalf("session was not renewed once: %d", logins)
			}
		})
	}
}
