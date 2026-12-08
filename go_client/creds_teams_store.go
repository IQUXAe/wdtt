package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The store is encrypted with a per-profile key supplied over stdin by the
// host. A file lock also serializes independent tunnel/diagnostic processes.
type teamsProvider struct {
	path              string
	key               []byte
	run               string
	allowPendingRetry bool
	post              func(context.Context, string, string, []byte, string) (map[string]json.RawMessage, time.Time, error)
	now               func() time.Time
}

type teamsGuest struct {
	Device       string          `json:"device"`
	Token        string          `json:"token,omitempty"`
	SN           string          `json:"sn,omitempty"`
	AIM          string          `json:"aim,omitempty"`
	CallToken    string          `json:"call_token,omitempty"`
	Session      string          `json:"session,omitempty"`
	Conversation string          `json:"conversation,omitempty"`
	Pending      string          `json:"pending,omitempty"`
	Run          string          `json:"run,omitempty"`
	At           time.Time       `json:"at"`
	Credentials  TurnCredentials `json:"credentials"`
}

type teamsDisk struct {
	Version    int                 `json:"version"`
	Groups     map[int]*teamsGuest `json:"groups"`
	Attempts   []time.Time         `json:"attempts"`
	PauseUntil time.Time           `json:"pause_until"`
	PauseCode  string              `json:"pause_code,omitempty"`
	PauseStage string              `json:"pause_stage,omitempty"`
}

var activeTeams *teamsProvider

func newTeamsProvider(path, encodedKey string, allowPendingRetry bool) (*teamsProvider, error) {
	key, err := base64.RawURLEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 || !filepath.IsAbs(path) {
		return nil, &teamsFailure{"storage", "STORAGE"}
	}
	p := &teamsProvider{path: path, key: key, run: uuid.NewString(), allowPendingRetry: allowPendingRetry, now: time.Now}
	dialer := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{Proxy: nil, DialContext: dialer.DialContext, TLSHandshakeTimeout: 12 * time.Second, ResponseHeaderTimeout: 20 * time.Second}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p.post = func(ctx context.Context, target, contentType string, body []byte, aim string) (map[string]json.RawMessage, time.Time, error) {
		// Fixed HTTPS destinations only. Never follow API redirects with tokens.
		if target != teamsCallsAPI && !strings.HasPrefix(target, teamsAPI) {
			return nil, time.Time{}, &teamsFailure{"request", "RESPONSE"}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, time.Time{}, &teamsFailure{"request", "RESPONSE"}
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Origin", "https://myteam.mail.ru")
		req.Header.Set("Referer", "https://myteam.mail.ru/")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")
		if aim != "" {
			req.Header.Set("X-Teams-Aimsid", aim)
		}
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, time.Time{}, ctx.Err()
			}
			return nil, time.Time{}, &teamsFailure{"network", "NETWORK"}
		}
		defer resp.Body.Close()
		date, _ := http.ParseTime(resp.Header.Get("Date"))
		if resp.StatusCode == 429 {
			reference := date
			if reference.IsZero() {
				reference = p.now()
			}
			return nil, date, &teamsDeferredFailure{&teamsFailure{"request", "LIMIT"}, teamsRetryAfter(resp.Header.Get("Retry-After"), reference)}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, date, &teamsFailure{"request", "HTTP_" + strconv.Itoa(resp.StatusCode)}
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024+1))
		if err != nil || len(raw) > 1024*1024 {
			return nil, date, &teamsFailure{"response", "RESPONSE"}
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(raw, &result) != nil || result == nil {
			return nil, date, &teamsFailure{"response", "RESPONSE"}
		}
		if err := teamsResponseError(result); err != nil {
			return nil, date, err
		}
		return result, date, nil
	}
	return p, nil
}

func (p *teamsProvider) read() (teamsDisk, error) {
	d := teamsDisk{Version: 1, Groups: make(map[int]*teamsGuest)}
	info, err := os.Lstat(p.path)
	if os.IsNotExist(err) {
		return d, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256*1024 {
		return d, &teamsFailure{"storage", "STORAGE"}
	}
	data, err := os.ReadFile(p.path)
	if err != nil {
		return d, &teamsFailure{"storage", "STORAGE"}
	}
	block, _ := aes.NewCipher(p.key)
	gcm, _ := cipher.NewGCM(block)
	if len(data) < gcm.NonceSize() {
		return d, &teamsFailure{"storage", "STORAGE"}
	}
	raw, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], []byte("wdtt-teams-v1"))
	if err != nil || json.Unmarshal(raw, &d) != nil || d.Version != 1 || d.Groups == nil || len(d.Groups) > 16 || len(d.Attempts) > 40 {
		return teamsDisk{}, &teamsFailure{"storage", "STORAGE"}
	}
	return d, nil
}

func (p *teamsProvider) save(d teamsDisk) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return &teamsFailure{"storage", "STORAGE"}
	}
	block, _ := aes.NewCipher(p.key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return &teamsFailure{"storage", "STORAGE"}
	}
	data := gcm.Seal(nonce, nonce, raw, []byte("wdtt-teams-v1"))
	f, err := os.CreateTemp(filepath.Dir(p.path), ".teams-*")
	if err != nil {
		return &teamsFailure{"storage", "STORAGE"}
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), p.path)
	}
	if err != nil {
		return &teamsFailure{"storage", "STORAGE"}
	}
	if err = syncTeamsDirectory(filepath.Dir(p.path)); err != nil {
		return &teamsFailure{"storage", "STORAGE"}
	}
	return nil
}

// Reserve before dispatch, including on an uncertain response. These are local
// circuit breakers, not a claim about a provider-approved service quota.
func (p *teamsProvider) reserve(ctx context.Context, d *teamsDisk, g *teamsGuest, stage string) error {
	now := p.now()
	recent := make([]time.Time, 0, len(d.Attempts))
	for _, at := range d.Attempts {
		if now.Sub(at) < 10*time.Minute {
			recent = append(recent, at)
		}
	}
	d.Attempts = recent
	if now.Before(d.PauseUntil) || len(recent) >= 40 {
		return &teamsFailure{stage, "LIMIT"}
	}
	if len(recent) > 0 {
		wait := 2*time.Second - now.Sub(recent[len(recent)-1])
		if wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	g.Pending = stage
	g.Run = p.run
	g.At = p.now()
	d.Attempts = append(d.Attempts, g.At)
	return p.save(*d)
}
