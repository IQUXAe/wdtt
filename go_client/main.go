package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"wdtt.local/proto"
)

func main() {
	if printRuntimeInfo() {
		return
	}
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	os.Args = normalizeBooleanFlagArgs(os.Args, "-turn-stream-first")
	os.Args = normalizeBooleanFlagArgs(os.Args, "-rt-masque")
	os.Args = normalizeBooleanFlagArgs(os.Args, "-rt-masque-accept-tos")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go runNativeShutdownGuard(ctx, cancel, sig, os.Exit, 1250*time.Millisecond)

	lifecycle := newTransportLifecycle()
	startupConfigCh := make(chan nativeStartupConfigResult, 1)
	lifecycle.startStdinControlLoop(cancel, startupConfigCh)

	ppid := os.Getppid()
	go func() {
		for {
			time.Sleep(2 * time.Second)
			if os.Getppid() != ppid {
				os.Exit(0)
			}
		}
	}()

	host := flag.String("turn", "", "переопределить IP TURN")
	port := flag.String("port", "", "переопределить порт TURN")
	listen := flag.String("listen", "127.0.0.1:9000", "локальный адрес")
	peerAddr := flag.String("peer", "", "адрес:порт VPS сервера")
	numW := flag.Int("n", 24, "количество воркеров (кратно 9)")
	configFirstStart := flag.Bool("config-first-start", false, "дождаться GETCONF перед запуском остальных воркеров")
	experiment := flag.String("transport-experiment", experimentAuto, "transport compatibility: auto|standard")
	metrics := flag.Bool("transport-metrics", false, "обезличенные метрики очередей и порядка пакетов")
	deviceID := flag.String("device-id", "unknown", "уникальный ID устройства")
	deviceInfo := flag.String("device-info", "", "JSON с безопасной информацией об устройстве")
	transportSessionFlag := flag.String("transport-session", "", "поколение текущего запуска транспорта")
	connPassword := flag.String("password", "", "пароль подключения")
	vkTeams := flag.Bool("vk-teams", true, "гостевой доступ ВК Teams без аккаунта и хешей")
	connectionUDPBackoff := flag.Int("connection-udp-backoff", 0, "пауза после недавнего отказа UDP, секунды")
	turnStreamFirst := flag.Bool("turn-stream-first", false, "использовать только TURN/TLS, TURN/TCP и MASQUE HTTP/2")
	turnSNI := flag.String("turn-sni", "", "SNI белого списка для TURN/TLS (используется только внешним TLS-соединением)")
	rtMasque := flag.Bool("rt-masque", false, "резерв WARP CONNECT-IP по разрешённым протоколам HTTP/2 и HTTP/3")
	rtMasqueConfig := flag.String("rt-masque-config", "", "путь к приватной конфигурации enrollment WARP MASQUE")
	rtMasqueAcceptTOS := flag.Bool("rt-masque-accept-tos", false, "пользователь подтвердил условия Cloudflare для первой регистрации WARP")
	warpAPIRelay := flag.String("warp-api-relay", "", "локальный loopback-выход только для регистрации WARP API")
	startupConfigStdin := flag.Bool("startup-config-stdin", false, "получить секретные параметры запуска из stdin")
	clientMode := flag.String("mode", "vpn", "режим выхода: vpn, auto, socks5 или http")
	proxyListen := flag.String("proxy-listen", "127.0.0.1:1080", "основной адрес автоматического прокси")
	proxyExtraListen := flag.String("proxy-extra-listen", "", "дополнительный точный IPv4-адрес прокси")
	proxyAuth := flag.Bool("proxy-auth", false, "требовать логин и пароль автоматического прокси из stdin")
	socksListen := flag.String("socks-listen", "127.0.0.1:1080", "локальный адрес SOCKS5")
	socksUDP := flag.Bool("socks-udp", true, "разрешить SOCKS5 UDP ASSOCIATE")
	socksAuth := flag.Bool("socks-auth", false, "требовать логин и пароль SOCKS5 из stdin")
	httpListen := flag.String("http-listen", "127.0.0.1:8080", "локальный адрес HTTP CONNECT")
	httpAuth := flag.Bool("http-auth", false, "требовать логин и пароль HTTP-прокси из stdin")
	proxyAllowedCIDR := flag.String("proxy-allow-cidr", "", "разрешённая подсеть клиента для LAN-прокси")

	flag.Parse()
	_ = vkTeams
	setupGlobalResolver()
	proto.MetricsEnabled.Store(*metrics)

	var startupSecrets nativeStartupSecrets
	if *startupConfigStdin {
		select {
		case result := <-startupConfigCh:
			if result.err != nil {
				log.Fatal("[КЛИЕНТ] Некорректная конфигурация запуска из stdin")
			}
			startupSecrets = result.secrets
			*connPassword = startupSecrets.ConnectionPassword
		case <-time.After(10 * time.Second):
			log.Fatal("[КЛИЕНТ] Конфигурация запуска из stdin не получена")
		case <-ctx.Done():
			return
		}
	}

	normalizedClientMode := strings.ToLower(strings.TrimSpace(*clientMode))
	if normalizedClientMode != "vpn" && normalizedClientMode != "auto" && normalizedClientMode != "socks5" && normalizedClientMode != "http" {
		log.Fatal("[КЛИЕНТ] Режим должен быть vpn, auto, socks5 или http")
	}
	if normalizedClientMode != "vpn" {
		primaryListen := *proxyListen
		authEnabled := *proxyAuth
		if normalizedClientMode == "socks5" {
			primaryListen = *socksListen
			authEnabled = *socksAuth
		} else if normalizedClientMode == "http" {
			primaryListen = *httpListen
			authEnabled = *httpAuth
		}
		listenAddresses := []string{primaryListen}
		if strings.TrimSpace(*proxyExtraListen) != "" {
			listenAddresses = append(listenAddresses, *proxyExtraListen)
		}
		if _, _, err := validateProxyListenAddresses(listenAddresses, *proxyAllowedCIDR, authEnabled); err != nil {
			log.Fatalf("[ПРОКСИ] %v", err)
		}
		if authEnabled && (startupSecrets.SocksUsername == "" || startupSecrets.SocksPassword == "") {
			log.Fatal("[ПРОКСИ] Включена аутентификация, но логин или пароль отсутствует")
		}
	}

	transportSession := normalizeTransportSession(*transportSessionFlag)
	if transportSession == "" {
		transportSession = newTransportSession()
	}

	teamsStorePath := startupSecrets.TeamsStore
	teamsStoreKey := startupSecrets.TeamsKey
	if teamsStorePath == "" && teamsStoreKey == "" && !*startupConfigStdin {
		tempDir, tempErr := os.MkdirTemp("", "wdtt-teams-*")
		if tempErr != nil {
			log.Fatal("[ВК Teams] Не удалось создать временное хранилище")
		}
		defer os.RemoveAll(tempDir)
		var rawKey [32]byte
		if _, randErr := rand.Read(rawKey[:]); randErr != nil {
			log.Fatal("[ВК Teams] Не удалось инициализировать ключ хранилища")
		}
		teamsStorePath = tempDir + string(os.PathSeparator) + "guest.enc"
		teamsStoreKey = base64.RawURLEncoding.EncodeToString(rawKey[:])
	}
	var err error
	activeTeams, err = newTeamsProvider(teamsStorePath, teamsStoreKey, startupSecrets.TeamsRetryPending)
	if err != nil {
		log.Fatal("[ВК Teams] Не удалось открыть защищённое хранилище")
	}
	log.Print("[ВК] Режим: Без аккаунта · ВК Teams")

	normalizedTurnSNI, turnSNIErr := normalizeTURNFrontSNI(*turnSNI)
	if turnSNIErr != nil {
		log.Fatalf("[КЛИЕНТ] Некорректный TURN SNI: %v", turnSNIErr)
	}
	mode := "UDP: сначала UDP, при недоступности — TCP/TLS"
	if *turnStreamFirst {
		mode = "TCP/TLS: внешний UDP и HTTP/3 запрещены"
	}
	log.Printf("[ПОДКЛЮЧЕНИЕ] %s", mode)
	if normalizedTurnSNI != "" {
		log.Printf("[TURN] Внешний TLS SNI=%s", normalizedTurnSNI)
	}

	if *peerAddr == "" {
		log.Fatal("[КЛИЕНТ] Нужен -peer")
	}
	cleanPeerAddr := strings.TrimSpace(*peerAddr)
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

	if *connPassword == "" {
		log.Fatal("[КЛИЕНТ] Нужен -password: WRAP ключ теперь выводится из пароля подключения")
	}
	wrapKey, err := proto.DeriveWrapKey(*connPassword)
	if err != nil {
		log.Fatalf("[КЛИЕНТ] Ошибка WRAP ключа: %v", err)
	}
	defer proto.ZeroBytes(wrapKey)

	if *numW > maxClientWorkers {
		*numW = maxClientWorkers
	}
	if *numW < workersPerGroup {
		*numW = workersPerGroup
	}
	*numW = (*numW / workersPerGroup) * workersPerGroup
	_ = configFirstStart

	var masqueManager *warpMasqueManager
	if *rtMasque {
		if err := configureWarpAPIRelay(*warpAPIRelay); err != nil {
			log.Printf("[MASQUE] Локальный выход для регистрации WARP отклонён: %v; продолжаем прямые попытки", err)
		}
		masqueManager, err = newWarpMasqueManager(ctx, *rtMasqueConfig, normalizedTurnSNI, *rtMasqueAcceptTOS)
		if err != nil {
			log.Printf("[MASQUE] Не удалось подготовить резерв: %v; подключение без MASQUE остаётся доступно", err)
			masqueManager = nil
		} else {
			defer masqueManager.Close()
			masqueManager.singleEnrollment = true
			if *turnStreamFirst {
				log.Print("[MASQUE] Включён резерв: только HTTP/2 (TCP/443); HTTP/3 запрещён режимом TCP/TLS")
			} else {
				log.Print("[MASQUE] Включён резерв: доступны HTTP/2 (TCP/443) и HTTP/3 (QUIC/443)")
			}
		}
	}

	if err := validateTransportExperiment(*experiment); err != nil {
		log.Fatal(err)
	}
	tp := &TurnParams{
		Experiment:  *experiment,
		Host:        *host,
		Port:        *port,
		TLSFrontSNI: normalizedTurnSNI,
		Masque:      masqueManager,
		WrapKey:     wrapKey,
		NoUDP:       *turnStreamFirst,
		Auto:        lifecycle.controller.Load(),
	}
	tp.Auto.configure("", *turnStreamFirst)
	tp.Auto.deferUDP(time.Duration(max(0, min(300, *connectionUDPBackoff))) * time.Second)
	lifecycle.mu.Lock()
	if lifecycle.sleeping {
		tp.Auto.command("DEVICE_SLEEP")
	}
	if atomic.LoadInt32(&lifecycle.pauseFlag) != 0 {
		tp.Auto.command("PAUSE")
	}
	lifecycle.controller.Store(tp.Auto)
	lifecycle.mu.Unlock()

	localConn := bindLocalRelaySocket(ctx, *listen)
	defer localConn.Close()
	_, localPort, _ := net.SplitHostPort(localConn.LocalAddr().String())
	if localPort == "" {
		localPort = "9000"
	}

	numGroups := *numW / workersPerGroup
	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")
	log.Printf("[КЛИЕНТ] Воркеров: %d (групп: %d, по %d)", *numW, numGroups, workersPerGroup)
	log.Print("[КЛИЕНТ] ВК Teams: гостевой доступ; хеши и личный аккаунт не используются")
	log.Printf("[КЛИЕНТ] Слушаю: %s | Пир: %s", *listen, cleanPeerAddr)
	log.Printf("[КЛИЕНТ] Протокол: UDP")
	log.Printf("[КЛИЕНТ] WRAP: ON (password HKDF + RTP obfs)")
	log.Printf("[WRAP] Ключ выведен из пароля, активен режим RTP obfs (без двойного шифрования)")
	log.Printf("[КЛИЕНТ] Идентификатор устройства инициализирован")
	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")

	stats := NewStats()
	shutdownCh := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(shutdownCh)
	}()
	go stats.RunLoop(shutdownCh)

	disp := NewDispatcher(ctx, localConn, stats, *experiment)
	disp.setUnansweredUserTrafficHealthEnabled(normalizedClientMode == "vpn")
	lifecycle.mu.Lock()
	lifecycle.activeDispatcher.Store(disp)
	if lifecycle.sleeping {
		disp.noteDeviceSleep()
	}
	lifecycle.mu.Unlock()
	defer disp.Shutdown()

	configCh := make(chan string, 1)
	configDone := make(chan struct{})
	go func() {
		defer close(configDone)
		select {
		case rawConf, ok := <-configCh:
			if !ok || rawConf == "" {
				return
			}
			finalConf := ensureConfigMTU(rawConf)
			if normalizedClientMode == "auto" || normalizedClientMode == "socks5" || normalizedClientMode == "http" {
				runLocalProxyMode(
					ctx, cancel, normalizedClientMode, finalConf,
					*proxyListen, *proxyExtraListen, *proxyAuth,
					*socksListen, *socksUDP, *socksAuth,
					*httpListen, *httpAuth, *proxyAllowedCIDR,
					startupSecrets.SocksUsername, startupSecrets.SocksPassword,
				)
				return
			}
			outputWireGuardConfig(finalConf)
		case <-ctx.Done():
		}
	}()

	var wg sync.WaitGroup
	workerIDCounter := 1
	startInterval := workerStartInterval(*turnStreamFirst)
	workerStarts := newStartPacer(startInterval)
	credentialRequests := newCredentialRequestGate(credentialRequestCooldown)
	configStartGate := newConfigFirstStartGate(true)
	primaryCredentialsReady := make(chan struct{})
	log.Printf("[КЛИЕНТ] Быстрый запуск: новый воркер каждые %v, запросы реквизитов последовательные", startInterval)
	log.Printf("[ВК Teams] Гостевых групп: %d; до %d потоков на группу", numGroups, workersPerGroup)

	for g := 0; g < numGroups; g++ {
		isFirst := g == 0
		var waitForPrimary <-chan struct{}
		var signalPrimary chan<- struct{}
		if isFirst {
			signalPrimary = primaryCredentialsReady
		} else {
			waitForPrimary = primaryCredentialsReady
		}

		ids := make([]int, workersPerGroup)
		for i := range ids {
			ids[i] = workerIDCounter
			workerIDCounter++
		}
		var cc chan<- string
		if isFirst {
			cc = configCh
		}

		wg.Add(1)
		go func(groupID int, isFirstGroup bool, configChan chan<- string, workerIds []int, waitCh <-chan struct{}, sigCh chan<- struct{}) {
			defer wg.Done()
			WorkerGroup(ctx, cancel, groupID, tp, peer, disp, localPort,
				isFirstGroup, configChan, workerIds, *numW, &lifecycle.pauseFlag,
				*deviceID, *connPassword, *deviceInfo, transportSession, stats, *turnStreamFirst,
				configStartGate, workerStarts, credentialRequests, waitCh, sigCh)
		}(g+1, isFirst, cc, ids, waitForPrimary, signalPrimary)
	}

	wg.Wait()
	close(configCh)
	<-configDone
	log.Println("[КЛИЕНТ] Все воркеры завершены")
}

func bindLocalRelaySocket(ctx context.Context, listenAddr string) net.PacketConn {
	var localConn net.PacketConn
	var err error
	for i := 0; localConn == nil && i < 5; i++ {
		localConn, err = net.ListenPacket("udp", listenAddr)
		if err == nil {
			break
		}
		log.Printf("[ОЖИДАНИЕ] Порт %s занят (возможно, старый процесс завершается). Жду... (%d/5)", listenAddr, i+1)
		time.Sleep(1 * time.Second)
	}
	if err != nil {
		log.Printf("[АВТО-ПОРТ] Порт %s всё ещё занят. Пробую случайный динамический порт...", listenAddr)
		localConn, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			log.Fatalf("[ФАТАЛ] Ошибка бинда динамического порта: %v", err)
		}
	}
	if uc, ok := localConn.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(socketBufSize)
		_ = uc.SetWriteBuffer(socketBufSize)
	}
	context.AfterFunc(ctx, func() { _ = localConn.Close() })
	return localConn
}

func ensureConfigMTU(rawConf string) string {
	if strings.Contains(rawConf, "MTU =") {
		return rawConf
	}
	lines := strings.Split(rawConf, "\n")
	newLines := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		newLines = append(newLines, line)
		if strings.TrimSpace(line) == "[Interface]" {
			newLines = append(newLines, "MTU = 1280")
		}
	}
	return strings.Join(newLines, "\n")
}

func runLocalProxyMode(
	ctx context.Context,
	cancel context.CancelFunc,
	mode, finalConf string,
	proxyListen, proxyExtraListen string,
	proxyAuth bool,
	socksListen string,
	socksUDP, socksAuth bool,
	httpListen string,
	httpAuth bool,
	proxyAllowedCIDR, username, password string,
) {
	wgDevice, tunnelNetwork, err := startSocksWireGuard(finalConf, conn.NewDefaultBind())
	if err != nil {
		log.Printf("PROXY_ERROR|Не удалось запустить userspace WireGuard: %v", err)
		cancel()
		return
	}
	defer wgDevice.Close()

	primaryListen := proxyListen
	authEnabled := proxyAuth
	if mode == "socks5" {
		primaryListen = socksListen
		authEnabled = socksAuth
	} else if mode == "http" {
		primaryListen = httpListen
		authEnabled = httpAuth
	}
	listenAddresses := []string{primaryListen}
	if strings.TrimSpace(proxyExtraListen) != "" {
		listenAddresses = append(listenAddresses, proxyExtraListen)
	}
	err = runUnifiedProxyServer(
		ctx, mode, listenAddresses, netstackSocksDialer{network: tunnelNetwork},
		authEnabled, username, password, socksUDP || mode == "auto", proxyAllowedCIDR,
		func(addresses []string) {
			log.Printf("PROXY_READY|%s|%s|udp=%t|auth=%t", mode, strings.Join(addresses, ","), socksUDP || mode == "auto", authEnabled)
		},
	)
	if err != nil && ctx.Err() == nil {
		if address, portInUse := proxyPortInUseAddress(err); portInUse {
			log.Printf("[ПРОКСИ] Порт занят: %s", address)
			log.Printf("PROXY_ERROR|port_in_use|%s", address)
		} else {
			log.Printf("PROXY_ERROR|startup|%v", err)
		}
		cancel()
	}
}
