package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every request is injected. These tests never contact a provider or create resources.
type teamsFixture struct {
	mu                      sync.Mutex
	now                     time.Time
	requests                []string
	fail                    string
	failErr                 error
	guestWrites, callWrites int
	t                       *testing.T
}

func teamsJSON(value any) map[string]json.RawMessage {
	raw, _ := json.Marshal(value)
	var result map[string]json.RawMessage
	_ = json.Unmarshal(raw, &result)
	return result
}
func (f *teamsFixture) clock() time.Time      { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
func (f *teamsFixture) shift(d time.Duration) { f.mu.Lock(); defer f.mu.Unlock(); f.now = f.now.Add(d) }
func (f *teamsFixture) post(_ context.Context, target, contentType string, body []byte, aim string) (map[string]json.RawMessage, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(3 * time.Second)
	stage := strings.TrimPrefix(target, teamsAPI)
	form, _ := url.ParseQuery(string(body))
	if target == teamsCallsAPI {
		stage = form.Get("method")
	}
	f.requests = append(f.requests, stage)
	if stage == "rapi/auth/guest" {
		f.guestWrites++
	}
	if stage == "vchat.startConversation" {
		f.callWrites++
	}
	if stage == f.fail {
		if f.failErr != nil {
			return nil, f.now, f.failErr
		}
		return nil, f.now, &teamsFailure{"network", "NETWORK"}
	}
	var response any
	switch stage {
	case "rapi/auth/guest":
		if contentType != "application/json" || !strings.Contains(string(body), "calls/probe") {
			f.t.Error("guest request contract")
		}
		response = map[string]any{"status": map[string]any{"code": 20000}, "results": map[string]any{"token": "guest-secret", "sn": "guest-sn"}}
	case "wim/aim/startSession":
		if form.Get("k") != "ic1zmlWFTdkiTnkL" || form.Get("a") != "guest-secret" || form.Get("deviceId") == "" {
			f.t.Error("session request contract")
		}
		response = map[string]any{"response": map[string]any{"statusCode": 200, "data": map[string]any{"aimsid": "aim-secret"}}}
	case "rapi/okcalls/getAuthToken":
		if aim != "aim-secret" {
			f.t.Error("missing Teams session header")
		}
		response = map[string]any{"status": map[string]any{"code": 20000}, "results": map[string]any{"token": "calls-secret"}}
	case "auth.anonymLogin":
		if form.Get("application_key") != teamsApplicationKey || !strings.Contains(form.Get("session_data"), "calls-secret") {
			f.t.Error("login request contract")
		}
		response = map[string]any{"session_key": "session-secret"}
	case "vchat.startConversation":
		if form.Get("protocolVersion") != "6" || form.Get("session_key") != "session-secret" || form.Get("conversationId") == "" {
			f.t.Error("call request contract")
		}
		response = map[string]any{"turn_server": map[string]any{
			"username":   strings.Join([]string{formatTeamsExpiry(f.now.Add(8 * time.Hour)), "guest"}, ":"),
			"credential": "turn-secret", "urls": []string{"turn:127.0.0.1:3478?transport=udp"},
		}}
	default:
		f.t.Fatalf("unexpected target %s", stage)
	}
	result := teamsJSON(response)
	return result, f.now, teamsResponseError(result)
}
func formatTeamsExpiry(at time.Time) string { return strconv.FormatInt(at.Unix(), 10) }
func newTeamsFixture(t *testing.T) (*teamsProvider, *teamsFixture) {
	t.Helper()
	f := &teamsFixture{now: time.Unix(1_800_000_000, 0), t: t}
	p, err := newTeamsProvider(filepath.Join(t.TempDir(), "guest.enc"), base64.RawURLEncoding.EncodeToString(make([]byte, 32)), false)
	if err != nil {
		t.Fatal(err)
	}
	p.post, p.now = f.post, f.clock
	return p, f
}
func reopenTeams(t *testing.T, p *teamsProvider, f *teamsFixture, explicit bool) *teamsProvider {
	t.Helper()
	next, err := newTeamsProvider(p.path, base64.RawURLEncoding.EncodeToString(p.key), explicit)
	if err != nil {
		t.Fatal(err)
	}
	next.post, next.now = f.post, f.clock
	return next
}
func requireTeamsCode(t *testing.T, err error, code string) {
	t.Helper()
	var failure *teamsFailure
	if !errors.As(err, &failure) || failure.Code != code {
		t.Fatalf("error=%v, expected %s", err, code)
	}
}

func TestTeamsPersistsAndReusesEncryptedCredentialsAcrossRestart(t *testing.T) {
	p, f := newTeamsFixture(t)
	first, err := p.fetch(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if first.Provider != "vk-teams" || first.Lifetime < 7*time.Hour {
		t.Fatalf("invalid credential lifetime/provider: %v", first.Lifetime)
	}
	data, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"guest-secret", "aim-secret", "calls-secret", "session-secret", "turn-secret"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("plaintext credential in store")
		}
	}
	next, err := reopenTeams(t, p, f, false).fetch(context.Background(), 1)
	if err != nil || next.Username != first.Username || f.guestWrites != 1 || f.callWrites != 1 || len(f.requests) != 5 {
		t.Fatalf("cached access not reused: %v, requests=%v", err, f.requests)
	}
	f.shift(9 * time.Hour)
	if _, err = p.fetch(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if f.guestWrites != 2 || f.callWrites != 2 {
		t.Fatal("expired credentials were reused")
	}
}

func TestTeamsResumesAfterReadFailureWithoutCreatingAnotherGuest(t *testing.T) {
	p, f := newTeamsFixture(t)
	f.fail = "rapi/okcalls/getAuthToken"
	_, err := p.fetch(context.Background(), 1)
	requireTeamsCode(t, err, "NETWORK")
	var failure *teamsFailure
	errors.As(err, &failure)
	if failure.Stage != "token" {
		t.Fatalf("wrong error stage: %s", failure.Stage)
	}
	f.fail = ""
	f.shift(time.Minute)
	if _, err = reopenTeams(t, p, f, false).fetch(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if f.guestWrites != 1 || f.callWrites != 1 {
		t.Fatal("successful guest stage replayed")
	}
}

func TestTeamsUncertainWritesDoNotReplayOnAutomaticRecovery(t *testing.T) {
	for _, stage := range []string{"rapi/auth/guest", "vchat.startConversation"} {
		t.Run(stage, func(t *testing.T) {
			p, f := newTeamsFixture(t)
			f.fail = stage
			_, err := p.fetch(context.Background(), 1)
			requireTeamsCode(t, err, "NETWORK")
			before := len(f.requests)
			f.fail = ""
			_, err = p.fetch(context.Background(), 1)
			requireTeamsCode(t, err, "RETRY_REQUIRED")
			f.shift(2 * time.Minute)
			_, err = reopenTeams(t, p, f, false).fetch(context.Background(), 1)
			requireTeamsCode(t, err, "RETRY_REQUIRED")
			if len(f.requests) != before {
				t.Fatal("uncertain write automatically replayed")
			}
			if _, err = reopenTeams(t, p, f, true).fetch(context.Background(), 1); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTeamsConcurrentProvidersShareOneGuestAndCall(t *testing.T) {
	p, f := newTeamsFixture(t)
	other := reopenTeams(t, p, f, false)
	var wg sync.WaitGroup
	wg.Add(2)
	for _, provider := range []*teamsProvider{p, other} {
		go func(p *teamsProvider) {
			defer wg.Done()
			if _, err := p.fetch(context.Background(), 1); err != nil {
				t.Error(err)
			}
		}(provider)
	}
	wg.Wait()
	if f.guestWrites != 1 || f.callWrites != 1 {
		t.Fatal("duplicate creation across processes/providers")
	}
}

func TestTeamsCorruptionAndWrongKeyDoNotTriggerNetworkFallback(t *testing.T) {
	p, f := newTeamsFixture(t)
	if _, err := p.fetch(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	wrong := reopenTeams(t, p, f, false)
	wrong.key = bytes.Repeat([]byte{1}, 32)
	_, err := wrong.fetch(context.Background(), 1)
	requireTeamsCode(t, err, "STORAGE")
	if err = os.WriteFile(p.path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = p.fetch(context.Background(), 1)
	requireTeamsCode(t, err, "STORAGE")
	if len(f.requests) != 5 {
		t.Fatal("storage failure caused account creation")
	}
}
func TestTeamsRateLimitSurvivesRestartButDoesNotBlockValidCache(t *testing.T) {
	p, f := newTeamsFixture(t)
	if _, err := p.fetch(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	d, err := p.read()
	if err != nil {
		t.Fatal(err)
	}
	d.Attempts = nil
	for i := 0; i < 40; i++ {
		d.Attempts = append(d.Attempts, f.clock())
	}
	if err = p.save(d); err != nil {
		t.Fatal(err)
	}
	next := reopenTeams(t, p, f, true)
	if _, err = next.fetch(context.Background(), 1); err != nil {
		t.Fatal("valid cache blocked by creation limit", err)
	}
	_, err = next.fetch(context.Background(), 2)
	requireTeamsCode(t, err, "LIMIT")
	if len(f.requests) != 5 {
		t.Fatal("limit did not prevent new requests")
	}
	f.shift(11 * time.Minute)
	if _, err = next.fetch(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
}

func TestTeamsCancellationAndSymlinkNeverDispatchRequests(t *testing.T) {
	p, f := newTeamsFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.fetch(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	target := filepath.Join(filepath.Dir(p.path), "target")
	_ = os.WriteFile(target, []byte("fixture"), 0600)
	if err := os.Symlink(target, p.path); err != nil {
		t.Skip("symlinks unavailable")
	}
	_, err := p.fetch(context.Background(), 1)
	requireTeamsCode(t, err, "STORAGE")
	if len(f.requests) != 0 {
		t.Fatal("unexpected request")
	}
}

func TestTeamsTURNRejectsExpiredMalformedAndUnboundedReplies(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, expiry := range []string{"invalid", formatTeamsExpiry(now.Add(-time.Hour)), formatTeamsExpiry(now.Add(48 * time.Hour))} {
		r := teamsJSON(map[string]any{"turn_server": map[string]any{"username": expiry + ":guest", "credential": "fixture", "urls": []string{"turn:127.0.0.1:3478"}}})
		_, err := parseTeamsTURN(r, now, now)
		requireTeamsCode(t, err, "RESPONSE")
	}
	for _, r := range []map[string]json.RawMessage{
		teamsJSON(map[string]any{"error_code": 1107}),
		teamsJSON(map[string]any{"response": map[string]any{"status": map[string]any{"code": 401}}}),
	} {
		var failure *teamsFailure
		if !errors.As(teamsResponseError(r), &failure) || !strings.HasPrefix(failure.Code, "API_") {
			t.Fatal("API error not classified")
		}
	}
}
