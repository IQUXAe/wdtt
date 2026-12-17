package main

// VK Teams is an independent guest credential provider. No personal VK
// session, invitation hash, cookie, or private backend is used by this path.
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	teamsAPI            = "https://u.myteam.vmailru.net/api/v149/"
	teamsCallsAPI       = "https://calls.okcdn.ru/fb.do"
	teamsApplicationKey = "CIAPPDKGDIHBABABA"
)

type teamsFailure struct{ Stage, Code string }

func (e *teamsFailure) Error() string { return "TEAMS_" + e.Code + " (" + e.Stage + ")" }

type teamsDeferredFailure struct {
	err  error
	wait time.Duration
}

func (e *teamsDeferredFailure) Error() string { return e.err.Error() }
func (e *teamsDeferredFailure) Unwrap() error { return e.err }

// Only acknowledged temporary refusals may replay creation. A timeout or
// malformed response to guest/call creation has an unknown outcome.
func teamsCanRetry(err error) bool {
	var f *teamsFailure
	if !errors.As(err, &f) {
		return false
	}
	if f.Code == "LIMIT" || f.Code == "HTTP_429" {
		return true
	}
	if (f.Stage == "call" || f.Stage == "login") && (f.Code == "API_2" || f.Code == "API_8" || f.Code == "API_11") {
		return true
	}
	if f.Stage == "guest" || f.Stage == "call" || f.Stage == "turn" {
		return false
	}
	if f.Stage == "session" && (f.Code == "API_408" || f.Code == "API_430" || f.Code == "API_607") {
		return true
	}
	return f.Code == "NETWORK" || f.Code == "RESPONSE" || f.Code == "HTTP_408" || strings.HasPrefix(f.Code, "HTTP_5")
}

func teamsRetryDelay(err error) time.Duration {
	var deferred *teamsDeferredFailure
	if errors.As(err, &deferred) && deferred.wait > 0 {
		return deferred.wait
	}
	return 30 * time.Second
}

func teamsRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseInt(value, 10, 32); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return time.Minute
}

func teamsResponseError(result map[string]json.RawMessage) error {
	if code := teamsNumber(result, "error_code"); code != 0 {
		failure := &teamsFailure{"calls", "API_" + strconv.Itoa(code)}
		if wait := teamsNumber(result, "wait_millis"); wait > 0 && int64(wait) <= int64((1<<63-1)/time.Millisecond) {
			return &teamsDeferredFailure{failure, time.Duration(wait) * time.Millisecond}
		}
		return failure
	}
	response := teamsObject(result, "response")
	for _, status := range []struct{ code, success int }{
		{teamsNumber(teamsObject(result, "status"), "code"), 20000},
		{teamsNumber(response, "statusCode"), 200},
		{teamsNumber(teamsObject(response, "status"), "code"), 200},
	} {
		if status.code != 0 && status.code != status.success {
			return &teamsFailure{"request", "API_" + strconv.Itoa(status.code)}
		}
	}
	return nil
}

func teamsStageError(stage string, err error) error {
	var failure *teamsFailure
	if errors.As(err, &failure) {
		mapped := &teamsFailure{stage, failure.Code}
		var deferred *teamsDeferredFailure
		if errors.As(err, &deferred) {
			return &teamsDeferredFailure{mapped, deferred.wait}
		}
		return mapped
	}
	return err
}

func teamsObject(value map[string]json.RawMessage, key string) map[string]json.RawMessage {
	var result map[string]json.RawMessage
	_ = json.Unmarshal(value[key], &result)
	return result
}

func teamsString(value map[string]json.RawMessage, key string) string {
	var s string
	_ = json.Unmarshal(value[key], &s)
	return s
}

func teamsNumber(value map[string]json.RawMessage, key string) int {
	var n int
	_ = json.Unmarshal(value[key], &n)
	return n
}

func teamsFetchedResult(c TurnCredentials, now time.Time) fetchedTurnCredentials {
	return fetchedTurnCredentials{
		Username: c.Username, Password: c.Password,
		ServerAddrs: cloneStringSlice(c.ServerAddrs), Lifetime: c.ExpiresAt.Sub(now), Provider: "vk-teams",
	}
}

func (p *teamsProvider) persistRetryPause(d *teamsDisk, g *teamsGuest, err error) error {
	var failure *teamsFailure
	if !errors.As(err, &failure) || !teamsCanRetry(err) {
		return err
	}
	g.Pending = ""
	wait := max(teamsRetryDelay(err), 30*time.Second)
	if failure.Code == "LIMIT" && len(d.Attempts) >= 40 {
		if remaining := d.Attempts[0].Add(10 * time.Minute).Sub(p.now()); remaining > wait {
			wait = remaining
		}
	}
	d.PauseUntil = p.now().Add(wait)
	d.PauseStage, d.PauseCode = failure.Stage, failure.Code
	if saveErr := p.save(*d); saveErr != nil {
		return saveErr
	}
	return &teamsDeferredFailure{failure, wait}
}

func (p *teamsProvider) fetch(ctx context.Context, group int) (fetchedTurnCredentials, error) {
	if group < 0 || group > 15 {
		return fetchedTurnCredentials{}, &teamsFailure{"group", "RESPONSE"}
	}
	if err := ctx.Err(); err != nil {
		return fetchedTurnCredentials{}, err
	}
	unlock, err := lockTeamsFile(ctx, p.path+".lock")
	if err != nil {
		if ctx.Err() != nil {
			return fetchedTurnCredentials{}, ctx.Err()
		}
		return fetchedTurnCredentials{}, &teamsFailure{"storage", "STORAGE"}
	}
	defer unlock()
	d, err := p.read()
	if err != nil {
		return fetchedTurnCredentials{}, err
	}
	now := p.now()
	g := d.Groups[group]
	if g != nil && g.Credentials.Username != "" && now.Add(time.Minute).Before(g.Credentials.ExpiresAt) {
		log.Printf("[ВК Teams] Группа %d: сохранённый гостевой доступ", group)
		return teamsFetchedResult(g.Credentials, now), nil
	}
	if now.Before(d.PauseUntil) {
		stage, code := d.PauseStage, d.PauseCode
		if stage == "" || code == "" {
			stage, code = "request", "LIMIT"
		}
		return fetchedTurnCredentials{}, &teamsDeferredFailure{&teamsFailure{stage, code}, d.PauseUntil.Sub(now)}
	}
	if g != nil && g.Pending != "" {
		if !p.allowPendingRetry || g.Run == p.run || now.Sub(g.At) < time.Minute {
			return fetchedTurnCredentials{}, &teamsFailure{g.Pending, "RETRY_REQUIRED"}
		}
		g = nil
	}
	if g == nil || g.Credentials.Username != "" {
		g = &teamsGuest{Device: uuid.NewString(), Conversation: uuid.NewString()}
		d.Groups[group] = g
	}
	if err = p.advanceWithSessionRetry(ctx, &d, g); err != nil {
		return fetchedTurnCredentials{}, p.persistRetryPause(&d, g, err)
	}
	return teamsFetchedResult(g.Credentials, p.now()), nil
}

func (p *teamsProvider) advanceWithSessionRetry(ctx context.Context, d *teamsDisk, g *teamsGuest) error {
	err := p.advance(ctx, d, g)
	var sessionFailure *teamsFailure
	if errors.As(err, &sessionFailure) && sessionFailure.Stage == "call" && sessionFailure.Code == "API_102" {
		g.Session, g.Pending = "", ""
		if saveErr := p.save(*d); saveErr != nil {
			return saveErr
		}
		log.Print("[ВК Teams] Сессия сервиса звонков истекла; однократно обновляем её с сохранённым гостевым доступом")
		return p.advance(ctx, d, g)
	}
	return err
}

func (p *teamsProvider) rejectCredentials(ctx context.Context, group int, user, pass string) error {
	unlock, err := lockTeamsFile(ctx, p.path+".lock")
	if err != nil {
		return err
	}
	defer unlock()
	d, err := p.read()
	if err != nil {
		return err
	}
	g := d.Groups[group]
	if g == nil || g.Credentials.Username != user || g.Credentials.Password != pass {
		return nil
	}
	if remaining := g.At.Add(time.Minute).Sub(p.now()); remaining > 0 {
		return &teamsDeferredFailure{&teamsFailure{"turn", "LIMIT"}, remaining}
	}
	g.Credentials.ExpiresAt = p.now()
	return p.save(d)
}

func teamsTURNRequiresRenewal(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unauthorized") || strings.Contains(message, "error 401") ||
		strings.Contains(message, "invalid credential") || strings.Contains(message, "turn allocate auth")
}

func retryTeamsCredentials(ctx context.Context, fetch func() credentialFetchResult, wait func(context.Context, time.Duration) error) credentialFetchResult {
	for {
		result := fetch()
		if !teamsCanRetry(result.err) {
			return result
		}
		if err := wait(ctx, teamsRetryDelay(result.err)); err != nil {
			return credentialFetchResult{err: err}
		}
	}
}

func waitTeamsRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func reportTeamsFailure(err error, group int) {
	var failure *teamsFailure
	if !errors.As(err, &failure) {
		return
	}
	prefix := "TEAMS_ERROR"
	if teamsCanRetry(err) {
		prefix = "TEAMS_RETRY"
	}
	fmt.Printf("%s|%s|%s|%d\n", prefix, failure.Code, failure.Stage, group)
}

func (p *teamsProvider) postJSONStage(ctx context.Context, stage, path string, value any, aim string) (map[string]json.RawMessage, error) {
	raw, _ := json.Marshal(value)
	r, _, err := p.post(ctx, teamsAPI+path, "application/json", raw, aim)
	return r, teamsStageError(stage, err)
}

func (p *teamsProvider) postFormStage(ctx context.Context, stage, target string, value url.Values) (map[string]json.RawMessage, time.Time, error) {
	r, date, err := p.post(ctx, target, "application/x-www-form-urlencoded", []byte(value.Encode()), "")
	return r, date, teamsStageError(stage, err)
}

func (p *teamsProvider) ensureGuestAndAIM(ctx context.Context, d *teamsDisk, g *teamsGuest) error {
	if g.Token == "" {
		if err := p.reserve(ctx, d, g, "guest"); err != nil {
			return err
		}
		log.Print("[ВК Teams] Получение гостевого доступа")
		r, err := p.postJSONStage(ctx, "guest", "rapi/auth/guest", map[string]any{"reqId": uuid.NewString(), "params": map[string]any{"name": "Guest", "scopes": []string{"calls/probe"}}}, "")
		if err != nil {
			return err
		}
		r = teamsObject(r, "results")
		g.Token, g.SN = teamsString(r, "token"), teamsString(r, "sn")
		if g.Token == "" || g.SN == "" {
			return &teamsFailure{"guest", "RESPONSE"}
		}
		g.Pending = ""
		if err = p.save(*d); err != nil {
			return err
		}
	}
	if g.AIM == "" {
		r, _, err := p.postFormStage(ctx, "session", teamsAPI+"wim/aim/startSession", url.Values{"ts": {strconv.FormatInt(p.now().Unix(), 10)}, "a": {g.Token}, "userSn": {g.SN}, "k": {"ic1zmlWFTdkiTnkL"}, "view": {"online"}, "clientName": {"webVKTeams"}, "language": {"en-US"}, "deviceId": {g.Device}, "sessionTimeout": {"2592000"}, "assertCaps": {"094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"}, "events": {"myInfo,presence,webrtcMsg"}})
		if err != nil {
			return err
		}
		g.AIM = teamsString(teamsObject(teamsObject(r, "response"), "data"), "aimsid")
		if g.AIM == "" {
			return &teamsFailure{"session", "RESPONSE"}
		}
		return p.save(*d)
	}
	return nil
}

func (p *teamsProvider) advance(ctx context.Context, d *teamsDisk, g *teamsGuest) error {
	if err := p.ensureGuestAndAIM(ctx, d, g); err != nil {
		return err
	}
	if g.CallToken == "" {
		r, err := p.postJSONStage(ctx, "token", "rapi/okcalls/getAuthToken", map[string]any{"reqId": uuid.NewString(), "aimsid": g.AIM}, g.AIM)
		if err != nil {
			return err
		}
		g.CallToken = teamsString(teamsObject(r, "results"), "token")
		if g.CallToken == "" {
			return &teamsFailure{"token", "RESPONSE"}
		}
		if err = p.save(*d); err != nil {
			return err
		}
	}
	if g.Session == "" {
		data, _ := json.Marshal(map[string]any{"version": 3, "device_id": g.Device, "client_version": "1.1", "client_type": "SDK_JS", "auth_token": g.CallToken})
		r, _, err := p.postFormStage(ctx, "login", teamsCallsAPI, url.Values{"method": {"auth.anonymLogin"}, "application_key": {teamsApplicationKey}, "format": {"JSON"}, "session_data": {string(data)}})
		if err != nil {
			return err
		}
		g.Session = teamsString(r, "session_key")
		if g.Session == "" {
			return &teamsFailure{"login", "RESPONSE"}
		}
		if err = p.save(*d); err != nil {
			return err
		}
	}
	if err := p.reserve(ctx, d, g, "call"); err != nil {
		return err
	}
	r, date, err := p.postFormStage(ctx, "call", teamsCallsAPI, url.Values{"method": {"vchat.startConversation"}, "application_key": {teamsApplicationKey}, "format": {"JSON"}, "session_key": {g.Session}, "anonymToken": {g.CallToken}, "conversationId": {g.Conversation}, "isVideo": {"false"}, "protocolVersion": {"6"}, "createJoinLink": {"true"}})
	if err != nil {
		return err
	}
	c, err := parseTeamsTURN(r, date, p.now())
	if err != nil {
		return err
	}
	g.Credentials, g.Pending = c, ""
	if err = p.save(*d); err != nil {
		return err
	}
	log.Print("[ВК Teams] Гостевой доступ получен и сохранён. Личный аккаунт не используется.")
	return nil
}

func parseTeamsTURN(r map[string]json.RawMessage, serverDate, now time.Time) (TurnCredentials, error) {
	t := teamsObject(r, "turn_server")
	user := teamsString(t, "username")
	password := teamsString(t, "credential")
	var addresses []string
	_ = json.Unmarshal(t["urls"], &addresses)
	seconds, err := strconv.ParseInt(strings.SplitN(user, ":", 2)[0], 10, 64)
	if serverDate.IsZero() {
		serverDate = now
	}
	lifetime := time.Unix(seconds, 0).Sub(serverDate)
	if err != nil || lifetime <= 2*time.Minute || lifetime > 24*time.Hour {
		return TurnCredentials{}, &teamsFailure{"turn", "RESPONSE"}
	}
	validated, err := validateTurnCredentials(user, password, addresses, lifetime)
	if err != nil {
		return TurnCredentials{}, err
	}
	validated.ExpiresAt = now.Add(lifetime - time.Minute)
	return validated, nil
}
