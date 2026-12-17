package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	warpAPIBaseURL           = "https://api.cloudflareclient.com/v0a4471"
	warpHTTPClient           = newWarpHTTPClient(false)
	warpFragmentedHTTPClient = newWarpHTTPClient(true)
	warpRelayHTTPClient      *http.Client
	warpRelayPreferred       atomic.Bool
)

// warpAPIFragmentConn divides only the first TLS ClientHello write. It leaves
// DNS, addresses, certificate validation, and all later HTTPS bytes untouched.
type warpAPIFragmentConn struct {
	net.Conn
	mu         sync.Mutex
	fragmented bool
	chunkSize  int
	delay      time.Duration
}

func isTLSClientHello(payload []byte) bool {
	return len(payload) >= 9 && payload[0] == 0x16 && payload[1] == 0x03 && payload[5] == 0x01
}

func (conn *warpAPIFragmentConn) Write(payload []byte) (int, error) {
	conn.mu.Lock()
	shouldFragment := !conn.fragmented && isTLSClientHello(payload)
	if shouldFragment {
		conn.fragmented = true
	}
	conn.mu.Unlock()
	if !shouldFragment {
		return conn.Conn.Write(payload)
	}
	chunkSize := conn.chunkSize
	if chunkSize <= 0 {
		chunkSize = warpAPIFragmentSize
	}
	return writeFragmented(conn.Conn, payload, chunkSize, conn.delay)
}

func newWarpHTTPClient(fragmentClientHello bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   warpAPIDialTimeout,
		KeepAlive: 30 * time.Second,
		Resolver:  deviceSystemResolver,
	}
	dialContext := dialer.DialContext
	forceHTTP2 := true
	var tlsConfig *tls.Config
	if fragmentClientHello {
		forceHTTP2 = false
		tlsConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		}
		dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			if tcp, ok := connection.(*net.TCPConn); ok {
				_ = tcp.SetNoDelay(true)
			}
			return &warpAPIFragmentConn{
				Conn:      connection,
				chunkSize: warpAPIFragmentSize,
				delay:     warpAPIFragmentDelay,
			}, nil
		}
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialContext,
			TLSClientConfig:       tlsConfig,
			ForceAttemptHTTP2:     forceHTTP2,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   warpAPITLSTimeout,
			ResponseHeaderTimeout: warpAPIHeaderTimeout,
		},
	}
}

func normalizeWarpAPIRelayAddress(address string) (string, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", errors.New("локальный выход API WARP должен иметь формат адрес:порт")
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || !ip.IsLoopback() {
		return "", errors.New("выход API WARP разрешён только через loopback Android")
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || !inRange(parsedPort, 1, 65535) {
		return "", errors.New("некорректный локальный порт выхода API WARP")
	}
	return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", parsedPort)), nil
}

func newWarpRelayHTTPClient(address string) (*http.Client, error) {
	normalized, err := normalizeWarpAPIRelayAddress(address)
	if err != nil {
		return nil, err
	}
	if normalized == "" {
		return nil, nil
	}
	dialer := &net.Dialer{Timeout: warpAPIDialTimeout, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, normalized)
			},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   warpAPITLSTimeout,
			ResponseHeaderTimeout: warpAPIHeaderTimeout,
		},
	}, nil
}

func configureWarpAPIRelay(address string) error {
	client, err := newWarpRelayHTTPClient(address)
	if err != nil {
		return err
	}
	warpRelayHTTPClient = client
	warpRelayPreferred.Store(false)
	return nil
}

type warpAPIRequestPhase string

const (
	warpAPIPhasePreparing warpAPIRequestPhase = "подготовка HTTPS-запроса"
	warpAPIPhaseDNS       warpAPIRequestPhase = "системный DNS Android"
	warpAPIPhaseTCP       warpAPIRequestPhase = "подключение TCP/443"
	warpAPIPhaseTLS       warpAPIRequestPhase = "TLS-рукопожатие"
	warpAPIPhaseWrite     warpAPIRequestPhase = "отправка HTTP-запроса"
	warpAPIPhaseResponse  warpAPIRequestPhase = "ожидание HTTP-ответа"
)

type warpAPIRequestTrace struct {
	mu             sync.Mutex
	phase          warpAPIRequestPhase
	requestWritten bool
	dnsLogged      bool
	tcpLogged      bool
	tlsLogged      bool
	writeLogged    bool
	responseLogged bool
	serverRelay    bool
}

func newWarpAPIRequestTrace(serverRelay ...bool) *warpAPIRequestTrace {
	return &warpAPIRequestTrace{
		phase:       warpAPIPhasePreparing,
		serverRelay: len(serverRelay) > 0 && serverRelay[0],
	}
}

func (trace *warpAPIRequestTrace) setPhase(phase warpAPIRequestPhase) {
	trace.mu.Lock()
	trace.phase = phase
	trace.mu.Unlock()
}

func (trace *warpAPIRequestTrace) snapshot() (warpAPIRequestPhase, bool) {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	return trace.phase, trace.requestWritten
}

func (trace *warpAPIRequestTrace) markOnce(flag *bool, msg string, args ...any) {
	trace.mu.Lock()
	shouldLog := !*flag
	*flag = true
	trace.mu.Unlock()
	if shouldLog {
		logMasque(msg, args...)
	}
}

func (trace *warpAPIRequestTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { trace.setPhase(warpAPIPhaseDNS) },
		DNSDone: func(info httptrace.DNSDoneInfo) {
			if info.Err == nil {
				trace.markOnce(&trace.dnsLogged, "API Cloudflare: системный DNS Android разрешил адрес ✓")
			}
		},
		ConnectStart: func(_, _ string) { trace.setPhase(warpAPIPhaseTCP) },
		ConnectDone: func(_, _ string, err error) {
			if err != nil {
				return
			}
			msg := "API Cloudflare: TCP/443 через системную сеть Android установлен ✓"
			if trace.serverRelay {
				msg = "API Cloudflare: защищённый выход через сервер профиля доступен ✓"
			}
			trace.markOnce(&trace.tcpLogged, msg)
		},
		TLSHandshakeStart: func() { trace.setPhase(warpAPIPhaseTLS) },
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			if err != nil {
				return
			}
			protocol := state.NegotiatedProtocol
			if protocol == "h2" {
				protocol = "HTTP/2"
			} else if protocol == "" {
				protocol = "HTTP/1.1"
			}
			trace.markOnce(&trace.tlsLogged, "API Cloudflare: TLS-рукопожатие завершено, согласован %s ✓", protocol)
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			trace.mu.Lock()
			trace.phase = warpAPIPhaseWrite
			if info.Err == nil {
				trace.requestWritten = true
				trace.phase = warpAPIPhaseResponse
			}
			shouldLog := info.Err == nil && !trace.writeLogged
			if shouldLog {
				trace.writeLogged = true
			}
			trace.mu.Unlock()
			if shouldLog {
				logMasque("API Cloudflare: HTTP-запрос отправлен, ожидаем ответ...")
			}
		},
		GotFirstResponseByte: func() {
			trace.setPhase(warpAPIPhaseResponse)
			trace.markOnce(&trace.responseLogged, "API Cloudflare: получен первый байт HTTP-ответа ✓")
		},
	}
}

func warpAPIRequest(ctx context.Context, method, url, token string, body any, out any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, serverRelayAttempt, err := executeWarpAPIWithRetries(ctx, method, url, token, encoded)
	if err != nil {
		return err
	}
	if serverRelayAttempt {
		warpRelayPreferred.Store(true)
		logMasque("API Cloudflare: защищённый выход через сервер профиля сработал ✓")
	}
	defer resp.Body.Close()
	return decodeWarpAPIResponse(resp, out)
}

func executeWarpAPIWithRetries(ctx context.Context, method, targetURL, token string, encoded []byte) (*http.Response, bool, error) {
	requestClient := warpHTTPClient
	fragmentedTLSAttempt, serverRelayAttempt := false, false
	maxAttempts := 2
	if warpRelayHTTPClient != nil && warpRelayPreferred.Load() {
		requestClient, serverRelayAttempt, maxAttempts = warpRelayHTTPClient, true, 1
	} else if warpRelayHTTPClient != nil {
		maxAttempts = 3
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, err := buildWarpAPIHTTPRequest(ctx, method, targetURL, token, encoded)
		if err != nil {
			return nil, false, err
		}
		requestTrace := newWarpAPIRequestTrace(serverRelayAttempt)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), requestTrace.clientTrace()))
		resp, err := requestClient.Do(req)
		if err == nil {
			return resp, serverRelayAttempt, nil
		}
		phase, requestWritten := requestTrace.snapshot()
		diagnosis := warpAPINetworkError(err, phase)
		if serverRelayAttempt {
			diagnosis = warpAPIRelayNetworkError(err, phase)
		}
		if attempt == 1 && !requestWritten && ctx.Err() == nil && warpAPICanRetryBeforeWrite(err) {
			requestClient.CloseIdleConnections()
			if warpAPIIsTLSHandshakeTimeout(err, phase) {
				fragmentedTLSAttempt = true
				requestClient = warpFragmentedHTTPClient
				logMasque("API Cloudflare: обычный TLS не прошёл до отправки данных — повторяем через TLS 1.2/HTTP 1.1 с разделённым ClientHello")
			} else {
				logMasque("API Cloudflare: %v; данные устройства ещё не отправлялись — выполняем одну безопасную повторную попытку", diagnosis)
			}
			continue
		}
		if attempt == 2 && warpRelayHTTPClient != nil && !requestWritten && ctx.Err() == nil && warpAPICanRetryBeforeWrite(err) {
			requestClient.CloseIdleConnections()
			requestClient, serverRelayAttempt = warpRelayHTTPClient, true
			logMasque("API Cloudflare: прямые HTTPS-пути недоступны до отправки данных — пробуем защищённый выход через сервер профиля")
			continue
		}
		return nil, false, formatWarpRetryError(diagnosis, serverRelayAttempt, fragmentedTLSAttempt)
	}
	return nil, false, errors.New("WARP API: исчерпаны попытки запроса")
}

func buildWarpAPIHTTPRequest(ctx context.Context, method, targetURL, token string, encoded []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "WARP for Android")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("Connection", "Keep-Alive")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func decodeWarpAPIResponse(resp *http.Response, out any) error {
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("чтение ответа WARP API (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New(warpAPIErrorMessage(resp.StatusCode, responseBody))
	}
	contentType := strings.Join(strings.Fields(resp.Header.Get("Content-Type")), " ")
	if len(contentType) > 80 {
		contentType = contentType[:80]
	}
	if contentType == "" {
		contentType = "не указан"
	}
	trimmedBody := bytes.TrimSpace(responseBody)
	if len(trimmedBody) == 0 {
		return fmt.Errorf("WARP API вернул пустой ответ: HTTP %d, Content-Type=%s", resp.StatusCode, contentType)
	}
	if !json.Valid(trimmedBody) {
		return fmt.Errorf("WARP API вернул ответ не в формате JSON: HTTP %d, Content-Type=%s, размер=%d байт", resp.StatusCode, contentType, len(responseBody))
	}
	if err := json.Unmarshal(responseBody, out); err != nil {
		return fmt.Errorf("структура JSON-ответа WARP API несовместима: HTTP %d, Content-Type=%s: %w", resp.StatusCode, contentType, err)
	}
	return nil
}
