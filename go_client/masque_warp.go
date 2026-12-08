package main

// The Cloudflare WARP MASQUE interoperability in this package is adapted from
// Diniboy1123/usque (MIT, commit 6aa03fc97d12848dce34eedbd187fb1077b5d1ea).
// It is intentionally isolated behind the explicit Android «Авто»/«TCP/TLS» +
// «MASQUE» opt-in. The ordinary WDTT transport never constructs this manager.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	warpConnectURI        = "https://cloudflareaccess.com"
	warpDefaultH2Endpoint = "162.159.198.2"
	warpMasqueMTU         = 1280
	warpConnectTimeout    = 12 * time.Second
	warpInnerDialTimeout  = 10 * time.Second
	warpAPIDialTimeout    = 10 * time.Second
	warpAPITLSTimeout     = 8 * time.Second
	warpAPIHeaderTimeout  = 12 * time.Second
	warpAPIFragmentSize   = 32
	warpAPIFragmentDelay  = 4 * time.Millisecond
	warpConfigVersion     = 1
	warpPacketHeadroom    = 1
)

type warpMasqueProtocol string

const (
	warpMasqueHTTP2 warpMasqueProtocol = "HTTP/2"
	warpMasqueHTTP3 warpMasqueProtocol = "HTTP/3"
)

func warpMasqueProtocolOrder(preferred warpMasqueProtocol) []warpMasqueProtocol {
	if preferred == warpMasqueHTTP3 {
		return []warpMasqueProtocol{warpMasqueHTTP3, warpMasqueHTTP2}
	}
	return []warpMasqueProtocol{warpMasqueHTTP2, warpMasqueHTTP3}
}

type warpMasqueManager struct {
	singleEnrollment    bool
	enrollmentAttempted bool
	ctx                 context.Context
	path                string
	sni                 string
	acceptTOS           bool

	mu         sync.Mutex
	config     *warpMasqueConfig
	configErr  error
	retryAfter time.Time
	preferred  warpMasqueProtocol
	transports map[warpMasqueProtocol]*warpMasqueTransport
	failures   map[warpMasqueProtocol]warpMasqueFailure
}

type warpMasqueFailure struct {
	err        error
	retryAfter time.Time
}

func newWarpMasqueManager(ctx context.Context, path, sni string, acceptTOS bool) (*warpMasqueManager, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("не указан путь конфигурации WARP MASQUE")
	}
	normalized, err := normalizeTURNFrontSNI(sni)
	if err != nil || normalized == "" {
		return nil, errors.New("для WARP MASQUE нужен корректный SNI белого списка")
	}
	return &warpMasqueManager{
		ctx:        ctx,
		path:       path,
		sni:        normalized,
		acceptTOS:  acceptTOS,
		transports: make(map[warpMasqueProtocol]*warpMasqueTransport),
		failures:   make(map[warpMasqueProtocol]warpMasqueFailure),
	}, nil
}

func (manager *warpMasqueManager) ensureConfigLocked() (*warpMasqueConfig, error) {
	if manager.config != nil {
		return manager.config, nil
	}
	if manager.configErr != nil && time.Now().Before(manager.retryAfter) {
		return nil, manager.configErr
	}
	cfg, err := loadWarpMasqueConfig(manager.path)
	if err == nil {
		manager.config = cfg
		manager.configErr = nil
		return cfg, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		manager.configErr = fmt.Errorf("сохранённая конфигурация WARP повреждена: %w", err)
		manager.retryAfter = time.Now().Add(5 * time.Minute)
		return nil, manager.configErr
	}
	if !manager.acceptTOS {
		return nil, errors.New("для первой регистрации WARP требуется согласие с условиями Cloudflare")
	}
	if manager.singleEnrollment && manager.enrollmentAttempted {
		return nil, errors.New("регистрация WARP уже запрашивалась; повтор только после нового подключения")
	}
	manager.enrollmentAttempted = true
	logMasque("регистрация начата: этап 1/4 — создаём отдельное устройство WARP в Cloudflare")
	enrollCtx, cancel := context.WithTimeout(manager.ctx, 40*time.Second)
	defer cancel()
	cfg, err = enrollWarpMasque(enrollCtx, "WDTT Plus")
	if err != nil {
		manager.configErr = err
		manager.retryAfter = time.Now().Add(30 * time.Second)
		return nil, manager.configErr
	}
	logMasque("этап 4/4 — сохраняем регистрацию WARP только в приватном хранилище приложения")
	if err := saveWarpMasqueConfig(manager.path, cfg); err != nil {
		manager.configErr = fmt.Errorf("этап 4/4, сохранение регистрации WARP: %w", err)
		manager.retryAfter = time.Now().Add(30 * time.Second)
		return nil, manager.configErr
	}
	manager.config = cfg
	manager.configErr = nil
	logMasque("этап 4/4 завершён: регистрация WARP сохранена в приватном хранилище приложения ✓")
	return cfg, nil
}

func (manager *warpMasqueManager) transportLocked(protocol warpMasqueProtocol) (*warpMasqueTransport, error) {
	if current := manager.transports[protocol]; current != nil {
		if current.alive() {
			return current, nil
		}
		delete(manager.transports, protocol)
	}
	if failure, ok := manager.failures[protocol]; ok {
		if time.Now().Before(failure.retryAfter) {
			return nil, failure.err
		}
		delete(manager.failures, protocol)
	}
	cfg, err := manager.ensureConfigLocked()
	if err != nil {
		return nil, err
	}
	logMasque("устанавливаем CONNECT-IP %s через TCP/443 или QUIC/443; внешний SNI=%s", protocol, manager.sni)
	transport, err := startWarpMasqueTransport(manager.ctx, cfg, manager.sni, protocol)
	if err != nil {
		manager.failures[protocol] = warpMasqueFailure{
			err:        err,
			retryAfter: time.Now().Add(30 * time.Second),
		}
		return nil, err
	}
	manager.transports[protocol] = transport
	delete(manager.failures, protocol)
	logMasque("CONNECT-IP %s установлен ✓", protocol)
	return transport, nil
}

func (manager *warpMasqueManager) DialContext(ctx context.Context, target string) (net.Conn, warpMasqueProtocol, error) {
	order := manager.protocolOrder()

	var failures []string
	for _, protocol := range order {
		conn, err := manager.dialProtocol(ctx, target, protocol)
		if err == nil {
			manager.markPreferred(protocol)
			return conn, protocol, nil
		}
		failures = append(failures, fmt.Sprintf("%s к %s: %v", protocol, target, err))
	}
	return nil, "", fmt.Errorf("ни один MASQUE-путь не сработал: %s", strings.Join(failures, "; "))
}

func (manager *warpMasqueManager) protocolOrder() []warpMasqueProtocol {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return warpMasqueProtocolOrder(manager.preferred)
}

func (manager *warpMasqueManager) dialProtocol(ctx context.Context, target string, protocol warpMasqueProtocol) (net.Conn, error) {
	manager.mu.Lock()
	transport, err := manager.transportLocked(protocol)
	manager.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return transport.DialContext(ctx, target)
}

func (manager *warpMasqueManager) markPreferred(protocol warpMasqueProtocol) {
	manager.mu.Lock()
	manager.preferred = protocol
	manager.mu.Unlock()
}

func (manager *warpMasqueManager) Close() {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for protocol, transport := range manager.transports {
		transport.Close()
		delete(manager.transports, protocol)
	}
}

func logMasque(format string, args ...any) {
	log.Printf("[MASQUE] "+format, args...)
}
