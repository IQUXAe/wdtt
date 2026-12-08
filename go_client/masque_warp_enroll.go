package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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
	total := 0
	for offset := 0; offset < len(payload); {
		end := min(offset+chunkSize, len(payload))
		written, err := writeFull(conn.Conn, payload[offset:end])
		total += written
		if err != nil {
			return total, err
		}
		offset = end
		if offset < len(payload) && conn.delay > 0 {
			time.Sleep(conn.delay)
		}
	}
	return total, nil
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

func inRange(value, minimum, maximum int) bool {
	return value >= minimum && value <= maximum
}

type warpMasqueConfig struct {
	Version        int    `json:"version"`
	PrivateKey     string `json:"private_key"`
	EndpointV4     string `json:"endpoint_v4"`
	EndpointH2V4   string `json:"endpoint_h2_v4"`
	EndpointPubKey string `json:"endpoint_pub_key"`
	DeviceID       string `json:"device_id"`
	AccessToken    string `json:"access_token"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
}

func (cfg *warpMasqueConfig) validate() error {
	if cfg == nil {
		return errors.New("пустая конфигурация WARP")
	}
	if cfg.Version != warpConfigVersion {
		return fmt.Errorf("неподдерживаемая версия конфигурации WARP: %d", cfg.Version)
	}
	if _, err := cfg.privateKey(); err != nil {
		return err
	}
	if _, err := cfg.endpointPublicKey(); err != nil {
		return err
	}
	if net.ParseIP(cfg.EndpointV4) == nil {
		return fmt.Errorf("некорректный WARP HTTP/3 endpoint: %q", cfg.EndpointV4)
	}
	if cfg.EndpointH2V4 == "" {
		cfg.EndpointH2V4 = warpDefaultH2Endpoint
	}
	if net.ParseIP(cfg.EndpointH2V4) == nil {
		return fmt.Errorf("некорректный WARP HTTP/2 endpoint: %q", cfg.EndpointH2V4)
	}
	if ip, err := netip.ParseAddr(cfg.IPv4); err != nil || !ip.Is4() {
		return fmt.Errorf("некорректный внутренний IPv4 WARP: %q", cfg.IPv4)
	}
	return nil
}

func (cfg *warpMasqueConfig) privateKey() (*ecdsa.PrivateKey, error) {
	encoded, err := base64.StdEncoding.DecodeString(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("декодирование приватного ключа WARP: %w", err)
	}
	key, err := x509.ParseECPrivateKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("разбор приватного ключа WARP: %w", err)
	}
	return key, nil
}

func (cfg *warpMasqueConfig) endpointPublicKey() (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(cfg.EndpointPubKey))
	if block == nil {
		return nil, errors.New("декодирование закреплённого ключа WARP endpoint")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("разбор закреплённого ключа WARP endpoint: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("закреплённый ключ WARP endpoint не является ECDSA")
	}
	return key, nil
}

func loadWarpMasqueConfig(path string) (*warpMasqueConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg warpMasqueConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("разбор конфигурации WARP: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func saveWarpMasqueConfig(path string, cfg *warpMasqueConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("создание каталога конфигурации WARP: %w", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("кодирование конфигурации WARP: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".rt-masque-*.tmp")
	if err != nil {
		return fmt.Errorf("создание временной конфигурации WARP: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("запись конфигурации WARP: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("синхронизация конфигурации WARP: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("закрытие конфигурации WARP: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("сохранение конфигурации WARP: %w", err)
	}
	committed = true
	return nil
}

type warpRegistrationRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FCMToken  string `json:"fcm_token"`
	TOS       string `json:"tos"`
	Model     string `json:"model"`
	Serial    string `json:"serial_number"`
	OSVersion string `json:"os_version"`
	KeyType   string `json:"key_type"`
	TunType   string `json:"tunnel_type"`
	Locale    string `json:"locale"`
}

type warpEnrollRequest struct {
	Key     string `json:"key"`
	KeyType string `json:"key_type"`
	TunType string `json:"tunnel_type"`
	Name    string `json:"name,omitempty"`
}

type warpAccountData struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4 string `json:"v4"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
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

func (trace *warpAPIRequestTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { trace.setPhase(warpAPIPhaseDNS) },
		DNSDone: func(info httptrace.DNSDoneInfo) {
			if info.Err != nil {
				return
			}
			trace.mu.Lock()
			shouldLog := !trace.dnsLogged
			trace.dnsLogged = true
			trace.mu.Unlock()
			if shouldLog {
				logMasque("API Cloudflare: системный DNS Android разрешил адрес ✓")
			}
		},
		ConnectStart: func(_, _ string) { trace.setPhase(warpAPIPhaseTCP) },
		ConnectDone: func(_, _ string, err error) {
			if err != nil {
				return
			}
			trace.mu.Lock()
			shouldLog := !trace.tcpLogged
			trace.tcpLogged = true
			trace.mu.Unlock()
			if shouldLog {
				if trace.serverRelay {
					logMasque("API Cloudflare: защищённый выход через сервер профиля доступен ✓")
				} else {
					logMasque("API Cloudflare: TCP/443 через системную сеть Android установлен ✓")
				}
			}
		},
		TLSHandshakeStart: func() { trace.setPhase(warpAPIPhaseTLS) },
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			if err != nil {
				return
			}
			trace.mu.Lock()
			shouldLog := !trace.tlsLogged
			trace.tlsLogged = true
			trace.mu.Unlock()
			if shouldLog {
				protocol := state.NegotiatedProtocol
				if protocol == "h2" {
					protocol = "HTTP/2"
				} else if protocol == "" {
					protocol = "HTTP/1.1"
				}
				logMasque("API Cloudflare: TLS-рукопожатие завершено, согласован %s ✓", protocol)
			}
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
			trace.mu.Lock()
			trace.phase = warpAPIPhaseResponse
			shouldLog := !trace.responseLogged
			trace.responseLogged = true
			trace.mu.Unlock()
			if shouldLog {
				logMasque("API Cloudflare: получен первый байт HTTP-ответа ✓")
			}
		},
	}
}

func warpAPIRequest(ctx context.Context, method, url, token string, body any, out any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var resp *http.Response
	requestClient := warpHTTPClient
	fragmentedTLSAttempt := false
	serverRelayAttempt := false
	maxAttempts := 2
	if warpRelayHTTPClient != nil && warpRelayPreferred.Load() {
		requestClient = warpRelayHTTPClient
		serverRelayAttempt = true
		maxAttempts = 1
	} else if warpRelayHTTPClient != nil {
		maxAttempts = 3
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, requestErr := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(encoded))
		if requestErr != nil {
			return requestErr
		}
		req.Header.Set("User-Agent", "WARP for Android")
		req.Header.Set("CF-Client-Version", "a-6.35-4471")
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("Connection", "Keep-Alive")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		requestTrace := newWarpAPIRequestTrace(serverRelayAttempt)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), requestTrace.clientTrace()))
		resp, err = requestClient.Do(req)
		if err == nil {
			break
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
		if attempt == 2 && warpRelayHTTPClient != nil && !requestWritten &&
			ctx.Err() == nil && warpAPICanRetryBeforeWrite(err) {
			requestClient.CloseIdleConnections()
			requestClient = warpRelayHTTPClient
			serverRelayAttempt = true
			logMasque("API Cloudflare: прямые HTTPS-пути недоступны до отправки данных — пробуем защищённый выход через сервер профиля")
			continue
		}
		if serverRelayAttempt {
			return diagnosis
		}
		if fragmentedTLSAttempt {
			detail := strings.TrimPrefix(diagnosis.Error(), "WARP API: ")
			return fmt.Errorf("WARP API: резерв TLS 1.2/HTTP 1.1 с разделённым ClientHello не сработал: %s", detail)
		}
		return diagnosis
	}
	if serverRelayAttempt {
		warpRelayPreferred.Store(true)
		logMasque("API Cloudflare: защищённый выход через сервер профиля сработал ✓")
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, 1<<20)
	responseBody, err := io.ReadAll(limited)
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
		return fmt.Errorf(
			"WARP API вернул ответ не в формате JSON: HTTP %d, Content-Type=%s, размер=%d байт",
			resp.StatusCode, contentType, len(responseBody),
		)
	}
	if err := json.Unmarshal(responseBody, out); err != nil {
		return fmt.Errorf(
			"структура JSON-ответа WARP API несовместима: HTTP %d, Content-Type=%s: %w",
			resp.StatusCode, contentType, err,
		)
	}
	return nil
}

func warpAPIRelayNetworkError(err error, phase warpAPIRequestPhase) error {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	var certificateErr x509.UnknownAuthorityError
	if errors.As(err, &certificateErr) {
		return errors.New("WARP API: выход через сервер профиля получил недоверенный сертификат Cloudflare; регистрация остановлена")
	}
	lowerDetail := strings.ToLower(err.Error())
	if strings.Contains(lowerDetail, "tls handshake timeout") || phase == warpAPIPhaseTLS {
		return fmt.Errorf("WARP API: выход через сервер профиля установлен, но TLS-рукопожатие Cloudflare не завершилось за %d с", int(warpAPITLSTimeout/time.Second))
	}
	if phase == warpAPIPhaseResponse {
		return fmt.Errorf("WARP API: HTTPS-запрос через сервер профиля отправлен, но Cloudflare не ответил за %d с", int(warpAPIHeaderTimeout/time.Second))
	}
	if phase == warpAPIPhaseTCP {
		return fmt.Errorf("WARP API: локальный SSH-выход не установил TCP-путь к Cloudflare за %d с", int(warpAPIDialTimeout/time.Second))
	}
	base := strings.TrimPrefix(warpAPINetworkError(err, phase).Error(), "WARP API: ")
	return fmt.Errorf("WARP API: выход через сервер профиля не сработал: %s", base)
}

func warpAPINetworkError(err error, phase warpAPIRequestPhase) error {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	detail := strings.Join(strings.Fields(err.Error()), " ")
	lowerDetail := strings.ToLower(detail)
	if strings.Contains(lowerDetail, "tls handshake timeout") {
		return fmt.Errorf("WARP API: тайм-аут TLS-рукопожатия (%d с) после успешного TCP/443; Cloudflare не завершил установку защищённого HTTPS-соединения", int(warpAPITLSTimeout/time.Second))
	}
	if strings.Contains(lowerDetail, "timeout awaiting response headers") || strings.Contains(lowerDetail, "timeout awaiting response") {
		return fmt.Errorf("WARP API: HTTP-запрос отправлен, но Cloudflare не прислал заголовки ответа за %d с", int(warpAPIHeaderTimeout/time.Second))
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return warpAPITimeoutForPhase(phase)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		dnsDetail := strings.Join(strings.Fields(dnsErr.Err), " ")
		if dnsDetail == "" {
			dnsDetail = "адрес не найден"
		}
		return fmt.Errorf("WARP API: системный DNS Android не разрешил %s: %s", dnsErr.Name, dnsDetail)
	}
	var certificateErr x509.UnknownAuthorityError
	if errors.As(err, &certificateErr) {
		return errors.New("WARP API: сертификат TLS выпущен неизвестным центром сертификации")
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		return warpAPITimeoutForPhase(phase)
	}
	if len(detail) > 200 {
		detail = detail[:200]
	}
	return fmt.Errorf("WARP API: сетевая ошибка на фазе «%s»: %s", phase, detail)
}

func warpAPITimeoutForPhase(phase warpAPIRequestPhase) error {
	switch phase {
	case warpAPIPhaseDNS:
		return errors.New("WARP API: тайм-аут системного DNS Android при разрешении адреса Cloudflare")
	case warpAPIPhaseTCP:
		return fmt.Errorf("WARP API: тайм-аут подключения TCP/443 к Cloudflare (%d с) после ответа системного DNS Android", int(warpAPIDialTimeout/time.Second))
	case warpAPIPhaseTLS:
		return fmt.Errorf("WARP API: тайм-аут TLS-рукопожатия (%d с) после успешного TCP/443; Cloudflare не завершил установку защищённого HTTPS-соединения", int(warpAPITLSTimeout/time.Second))
	case warpAPIPhaseWrite:
		return errors.New("WARP API: тайм-аут при отправке HTTPS-запроса в Cloudflare")
	case warpAPIPhaseResponse:
		return fmt.Errorf("WARP API: HTTP-запрос отправлен, но Cloudflare не прислал ответ за %d с", int(warpAPIHeaderTimeout/time.Second))
	default:
		return errors.New("WARP API: превышено общее время ожидания HTTPS-запроса")
	}
}

func warpAPICanRetryBeforeWrite(err error) bool {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var certificateErr x509.UnknownAuthorityError
	if errors.As(err, &certificateErr) {
		return false
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && (networkErr.Timeout() || networkErr.Temporary())
}

func warpAPIIsTLSHandshakeTimeout(err error, phase warpAPIRequestPhase) bool {
	if phase != warpAPIPhaseTLS {
		return false
	}
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if strings.Contains(strings.ToLower(err.Error()), "tls handshake timeout") {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && networkErr.Timeout()
}

func warpAPIErrorMessage(status int, responseBody []byte) string {
	var payload struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	details := make([]string, 0, 2)
	if json.Unmarshal(responseBody, &payload) == nil {
		for _, item := range payload.Errors {
			message := strings.Join(strings.Fields(item.Message), " ")
			if len(message) > 160 {
				message = message[:160]
			}
			if item.Code != 0 && message != "" {
				details = append(details, fmt.Sprintf("code=%d %s", item.Code, message))
			} else if item.Code != 0 {
				details = append(details, fmt.Sprintf("code=%d", item.Code))
			} else if message != "" {
				details = append(details, message)
			}
			if len(details) == 2 {
				break
			}
		}
	}
	if len(details) == 0 {
		return fmt.Sprintf("WARP API HTTP %d", status)
	}
	return fmt.Sprintf("WARP API HTTP %d: %s", status, strings.Join(details, "; "))
}

func randomBytes(size int) ([]byte, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return nil, err
	}
	return value, nil
}

func endpointHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		host = strings.Trim(host, "[]")
		if net.ParseIP(host) == nil {
			return "", fmt.Errorf("некорректный endpoint %q", raw)
		}
		return host, nil
	}
	host := strings.Trim(raw, "[]")
	if net.ParseIP(host) == nil {
		return "", fmt.Errorf("некорректный endpoint %q", raw)
	}
	return host, nil
}

func enrollWarpMasque(ctx context.Context, deviceName string) (*warpMasqueConfig, error) {
	wgKey, err := randomBytes(32)
	if err != nil {
		return nil, fmt.Errorf("этап 1/4, создание ключа устройства WARP: %w", err)
	}
	serial, err := randomBytes(8)
	if err != nil {
		return nil, fmt.Errorf("этап 1/4, создание идентификатора устройства WARP: %w", err)
	}
	registration := warpRegistrationRequest{
		Key:     base64.StdEncoding.EncodeToString(wgKey),
		TOS:     time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		Model:   "Android",
		Serial:  hex.EncodeToString(serial),
		KeyType: "curve25519",
		TunType: "wireguard",
		Locale:  "ru_RU",
	}
	var registered warpAccountData
	if err := warpAPIRequest(ctx, http.MethodPost, warpAPIBaseURL+"/reg", "", registration, &registered); err != nil {
		return nil, fmt.Errorf("этап 1/4, создание устройства WARP: %w", err)
	}
	if registered.ID == "" || registered.Token == "" {
		return nil, errors.New("этап 1/4, создание устройства WARP: Cloudflare не вернул ID или токен")
	}
	logMasque("этап 1/4 завершён: устройство WARP создано в Cloudflare; этап 2/4 — включаем для него MASQUE")

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("этап 2/4, создание ключа MASQUE: %w", err)
	}
	privateDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("этап 2/4, кодирование приватного ключа MASQUE: %w", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("этап 2/4, кодирование публичного ключа MASQUE: %w", err)
	}
	enrollment := warpEnrollRequest{
		Key:     base64.StdEncoding.EncodeToString(publicDER),
		KeyType: "secp256r1",
		TunType: "masque",
		Name:    deviceName,
	}
	var enrolled warpAccountData
	if err := warpAPIRequest(ctx, http.MethodPatch, warpAPIBaseURL+"/reg/"+registered.ID, registered.Token, enrollment, &enrolled); err != nil {
		return nil, fmt.Errorf("этап 2/4, включение MASQUE для устройства WARP: %w", err)
	}
	if len(enrolled.Config.Peers) == 0 {
		return nil, errors.New("этап 2/4, включение MASQUE: Cloudflare не вернул адрес MASQUE")
	}
	logMasque("этап 2/4 завершён: Cloudflare принял ключ MASQUE; этап 3/4 — проверяем адреса и ключ сервера")
	endpoint, err := endpointHost(enrolled.Config.Peers[0].Endpoint.V4)
	if err != nil {
		return nil, fmt.Errorf("этап 3/4, проверка адреса MASQUE: %w", err)
	}
	cfg := &warpMasqueConfig{
		Version:        warpConfigVersion,
		PrivateKey:     base64.StdEncoding.EncodeToString(privateDER),
		EndpointV4:     endpoint,
		EndpointH2V4:   warpDefaultH2Endpoint,
		EndpointPubKey: enrolled.Config.Peers[0].PublicKey,
		DeviceID:       enrolled.ID,
		AccessToken:    registered.Token,
		IPv4:           enrolled.Config.Interface.Addresses.V4,
		IPv6:           enrolled.Config.Interface.Addresses.V6,
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("этап 3/4, проверка ответа Cloudflare: неполная конфигурация WARP: %w", err)
	}
	logMasque("этап 3/4 завершён: конфигурация MASQUE корректна")
	return cfg, nil
}
