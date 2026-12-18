package main

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cake-net/proto"
)

func main() {
	if printRuntimeInfo() {
		return
	}
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go runNativeShutdownGuard(ctx, cancel, sig, os.Exit, 1250*time.Millisecond)

	lifecycle := newTransportLifecycle()
	startupConfigCh := make(chan nativeStartupConfigResult, 1)
	lifecycle.startStdinControlLoop(cancel, startupConfigCh)

	opts := parseClientCLIOptions()
	setupGlobalResolver()
	proto.MetricsEnabled.Store(opts.metrics)

	secrets := waitForStartupSecrets(ctx, opts.startupConfigStdin, startupConfigCh)
	if ctx.Err() != nil {
		return
	}
	validateProxyModeOptions(opts, secrets)

	profile, err := resolveClientProfile(
		opts.link, opts.peerAddr, opts.obfsKey, opts.serverPub, opts.clientPriv, opts.clientAddr,
		opts.dns, opts.mtu, secrets,
	)
	if err != nil {
		log.Fatalf("[КЛИЕНТ] Некорректный профиль подключения: %v", err)
	}
	obfsKey, err := proto.ParseObfsKey(profile.ObfsKey)
	if err != nil {
		log.Fatalf("[КЛИЕНТ] Ошибка ключа обфускации: %v", err)
	}
	defer proto.ZeroBytes(obfsKey)

	cleanupTeams := initTeamsGuestStore(secrets, opts.startupConfigStdin)
	defer cleanupTeams()

	runClientRuntime(ctx, cancel, lifecycle, opts, secrets, profile, obfsKey)
}

func waitForStartupSecrets(ctx context.Context, fromStdin bool, ch <-chan nativeStartupConfigResult) nativeStartupSecrets {
	if !fromStdin {
		return nativeStartupSecrets{}
	}
	select {
	case result := <-ch:
		if result.err != nil {
			log.Fatal("[КЛИЕНТ] Некорректная конфигурация запуска из stdin")
		}
		return result.secrets
	case <-time.After(10 * time.Second):
		log.Fatal("[КЛИЕНТ] Конфигурация запуска из stdin не получена")
	case <-ctx.Done():
	}
	return nativeStartupSecrets{}
}

func runClientRuntime(
	ctx context.Context,
	cancel context.CancelFunc,
	lifecycle *transportLifecycle,
	opts clientCLIOptions,
	secrets nativeStartupSecrets,
	profile proto.ClientProfile,
	obfsKey []byte,
) {
	normalizedTurnSNI := mustValidateRuntimeOptions(opts)
	cleanPeerAddr := net.JoinHostPort(profile.Host, strconv.Itoa(profile.Port))
	peerEndpoint, err := parsePeerEndpoint(cleanPeerAddr)
	if err != nil {
		log.Fatalf("[КЛИЕНТ] Ошибка адреса сервера: %v", err)
	}
	peer, err := waitForPeerUDPAddr(ctx, peerEndpoint)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		log.Fatalf("[КЛИЕНТ] Не удалось определить адрес сервера: %v", err)
	}
	if masqueManager := initMasqueManager(ctx, opts, normalizedTurnSNI); masqueManager != nil {
		defer masqueManager.Close()
		runClientWorkers(ctx, cancel, lifecycle, opts, secrets, profile, obfsKey, normalizedTurnSNI, masqueManager, cleanPeerAddr, peerEndpoint, peer)
		return
	}
	runClientWorkers(ctx, cancel, lifecycle, opts, secrets, profile, obfsKey, normalizedTurnSNI, nil, cleanPeerAddr, peerEndpoint, peer)
}

func mustValidateRuntimeOptions(opts clientCLIOptions) string {
	normalizedTurnSNI, turnSNIErr := normalizeTURNFrontSNI(opts.turnSNI)
	if turnSNIErr != nil {
		log.Fatalf("[КЛИЕНТ] Некорректный TURN SNI: %v", turnSNIErr)
	}
	if err := validateTransportExperiment(opts.experiment); err != nil {
		log.Fatal(err)
	}
	logConnectionBanner(opts.turnStreamFirst, normalizedTurnSNI)
	return normalizedTurnSNI
}

func openOptionalLocalUDPSocket(ctx context.Context, listenAddr string) (packetTUNIO, error) {
	c, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	if uc, ok := c.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(socketBufSize)
		_ = uc.SetWriteBuffer(socketBufSize)
	}
	context.AfterFunc(ctx, func() { _ = c.Close() })
	return &relayPacketTUNAdapter{conn: c}, nil
}

func runClientWorkers(
	ctx context.Context,
	cancel context.CancelFunc,
	lifecycle *transportLifecycle,
	opts clientCLIOptions,
	secrets nativeStartupSecrets,
	profile proto.ClientProfile,
	obfsKey []byte,
	normalizedTurnSNI string,
	masqueManager *warpMasqueManager,
	cleanPeerAddr string,
	peerEndpoint peerEndpoint,
	peer *net.UDPAddr,
) {
	tp := buildTurnParams(lifecycle, opts, normalizedTurnSNI, masqueManager, obfsKey, profile, peerEndpoint, peer)
	var tunIO packetTUNIO
	if opts.clientMode == "vpn" && opts.tunIPC == "" {
		var tunLabel string
		tunIO, tunLabel = openClientPacketTUN(ctx, opts, profile)
		if tunIO == nil {
			return
		}
		defer tunIO.Close()
		log.Printf("[TUN] Интерфейс активен: %s", tunLabel)
	}
	logClientSummary(opts, profile, cleanPeerAddr, peer)

	stats := NewStats()
	shutdownCh := make(chan struct{})
	go func() { <-ctx.Done(); close(shutdownCh) }()
	go stats.RunLoop(shutdownCh)

	disp := newClientDispatcher(ctx, lifecycle, tunIO, stats, profile, opts.clientMode)
	defer disp.Shutdown()
	go monitorParentProcess(ctx, cancel, disp, tunIO)

	onTunnelReady, tunnelDone := startTunnelReadyHandler(ctx, cancel, opts, secrets, profile, disp)
	launchWorkerGroups(ctx, cancel, lifecycle, opts, tp, peer, disp, stats, onTunnelReady)
	<-tunnelDone
	log.Println("[КЛИЕНТ] Все воркеры завершены")
}

func logConnectionBanner(turnStreamFirst bool, turnSNI string) {
	mode := "UDP: сначала UDP, при недоступности — TCP/TLS"
	if turnStreamFirst {
		mode = "TCP/TLS: внешний UDP и HTTP/3 запрещены"
	}
	log.Printf("[ПОДКЛЮЧЕНИЕ] %s", mode)
	if turnSNI != "" {
		log.Printf("[TURN] Внешний TLS SNI=%s", turnSNI)
	}
}

func logClientSummary(opts clientCLIOptions, profile proto.ClientProfile, cleanPeerAddr string, peer *net.UDPAddr) {
	numGroups := opts.numWorkers / workersPerGroup
	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")
	log.Printf("[КЛИЕНТ] Воркеров: %d (групп: %d, по %d)", opts.numWorkers, numGroups, workersPerGroup)
	log.Print("[КЛИЕНТ] ВК Teams: гостевой доступ; личный аккаунт не используется")
	log.Printf("[КЛИЕНТ] Сервер: %s -> %s | Режим: %s", cleanPeerAddr, peer.IP, opts.clientMode)
	log.Printf("[КЛИЕНТ] Протокол: Cake %s (1-pass AEAD, %s + Hybrid L3/L4) | Адрес=%s | DNS=%s | MTU=%d", proto.CakeVersion, proto.CipherName(proto.NegotiateCipher(proto.PreferredCipherCaps(), proto.PreferredCipherCaps())), profile.Address, profile.DNS, profile.MTU)
	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")
}

func buildTurnParams(
	lifecycle *transportLifecycle,
	opts clientCLIOptions,
	turnSNI string,
	masque *warpMasqueManager,
	obfsKey []byte,
	profile proto.ClientProfile,
	peerEndpoint peerEndpoint,
	initialPeer *net.UDPAddr,
) *TurnParams {
	tp := &TurnParams{
		Experiment:  opts.experiment,
		Host:        opts.turnHost,
		Port:        opts.turnPort,
		TLSFrontSNI: turnSNI,
		Masque:      masque,
		WrapKey:     obfsKey,
		Profile:     profile,
		NoUDP:       opts.turnStreamFirst,
		Auto:        lifecycle.controller.Load(),
		RefreshPeer: newPeerAddressRefresher(peerEndpoint, initialPeer),
	}
	tp.Auto.configure("", opts.turnStreamFirst)
	tp.Auto.deferUDP(time.Duration(max(0, min(300, opts.connectionUDPBackoff))) * time.Second)
	lifecycle.mu.Lock()
	if lifecycle.sleeping {
		tp.Auto.command("DEVICE_SLEEP")
	}
	if atomic.LoadInt32(&lifecycle.pauseFlag) != 0 {
		tp.Auto.command("PAUSE")
	}
	lifecycle.controller.Store(tp.Auto)
	lifecycle.mu.Unlock()
	return tp
}

func newClientDispatcher(
	ctx context.Context,
	lifecycle *transportLifecycle,
	tunIO packetTUNIO,
	stats *Stats,
	profile proto.ClientProfile,
	clientMode string,
) *Dispatcher {
	disp := NewDispatcher(ctx, tunIO, stats, profile.DNS, profile.Address, profile.MTU)
	disp.setUnansweredUserTrafficHealthEnabled(clientMode == "vpn")
	lifecycle.mu.Lock()
	lifecycle.activeDispatcher.Store(disp)
	if lifecycle.sleeping {
		disp.noteDeviceSleep()
	}
	lifecycle.mu.Unlock()
	return disp
}

func startTunnelReadyHandler(
	ctx context.Context,
	cancel context.CancelFunc,
	opts clientCLIOptions,
	secrets nativeStartupSecrets,
	profile proto.ClientProfile,
	disp *Dispatcher,
) (func(), <-chan struct{}) {
	tunnelReadyCh := make(chan struct{})
	var tunnelReadyOnce sync.Once
	onReady := func() {
		tunnelReadyOnce.Do(func() { close(tunnelReadyCh) })
	}
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		select {
		case <-tunnelReadyCh:
			if opts.clientMode != "vpn" {
				runLocalProxyMode(ctx, cancel, opts, disp.streams, secrets)
				return
			}
			if opts.tunIPC != "" {
				startClientTUNIPC(ctx, cancel, opts.tunIPC, disp, profile)
			}
			emitCakeReadyConfig(profile)
		case <-ctx.Done():
		}
	}()
	return onReady, tunnelDone
}

func launchWorkerGroups(
	ctx context.Context,
	cancel context.CancelFunc,
	lifecycle *transportLifecycle,
	opts clientCLIOptions,
	tp *TurnParams,
	peer *net.UDPAddr,
	disp *Dispatcher,
	stats *Stats,
	onTunnelReady func(),
) {
	transportSession := normalizeTransportSession(opts.transportSession)
	if transportSession == "" {
		transportSession = newTransportSession()
	}
	numGroups := opts.numWorkers / workersPerGroup
	startInterval := workerStartInterval(opts.turnStreamFirst)
	workerStarts := newStartPacer(startInterval)
	credentialRequests := newCredentialRequestGate(credentialRequestCooldown)
	configStartGate := newConfigFirstStartGate(true)
	primaryCredentialsReady := make(chan struct{})
	log.Printf("[КЛИЕНТ] Быстрый запуск: новый воркер каждые %v, запросы реквизитов последовательные", startInterval)
	log.Printf("[ВК Teams] Гостевых групп: %d; до %d потоков на группу", numGroups, workersPerGroup)

	var wg sync.WaitGroup
	workerIDCounter := 1
	for g := 0; g < numGroups; g++ {
		isFirst := g == 0
		var waitForPrimary <-chan struct{}
		var signalPrimary chan<- struct{}
		var readyHook func()
		if isFirst {
			signalPrimary = primaryCredentialsReady
			readyHook = onTunnelReady
		} else {
			waitForPrimary = primaryCredentialsReady
		}
		ids := make([]int, workersPerGroup)
		for i := range ids {
			ids[i] = workerIDCounter
			workerIDCounter++
		}
		wg.Add(1)
		go func(groupID int, isFirstGroup bool, readyCb func(), workerIds []int, waitCh <-chan struct{}, sigCh chan<- struct{}) {
			defer wg.Done()
			WorkerGroup(ctx, cancel, groupID, tp, peer, disp,
				isFirstGroup, readyCb, workerIds, &lifecycle.pauseFlag,
				transportSession, stats, opts.turnStreamFirst,
				configStartGate, workerStarts, credentialRequests, waitCh, sigCh)
		}(g+1, isFirst, readyHook, ids, waitForPrimary, signalPrimary)
	}
	wg.Wait()
}

func monitorParentProcess(ctx context.Context, cancel context.CancelFunc, disp *Dispatcher, tunIO packetTUNIO) {
	ppid := os.Getppid()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if os.Getppid() != ppid {
				cancel()
				if disp != nil {
					disp.Shutdown()
				}
				if tunIO != nil {
					_ = tunIO.Close()
				}
				os.Exit(0)
			}
		}
	}
}
