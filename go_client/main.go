package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"

	"golang.zx2c4.com/wireguard/conn"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"wdtt.local/proto"
)

const startupConfigPrefix = "START_CONFIG|"

type nativeStartupSecrets struct {
	ConnectionPassword string         `json:"connection_password"`
	SocksUsername      string         `json:"socks_username,omitempty"`
	SocksPassword      string         `json:"socks_password,omitempty"`
	Routing            *systemRouting `json:"routing,omitempty"`
	TeamsStore         string         `json:"teams_store,omitempty"`
	TeamsKey           string         `json:"teams_key,omitempty"`
	TeamsRetryPending  bool           `json:"teams_retry_pending,omitempty"`
}

type nativeStartupConfigResult struct {
	secrets nativeStartupSecrets
	err     error
}

func decodeNativeStartupSecrets(payload string) (nativeStartupSecrets, error) {
	const maxStartupConfigBytes = 32 * 1024
	maxEncodedStartupConfig := base64.RawURLEncoding.EncodedLen(maxStartupConfigBytes)
	if payload == "" || len(payload) > maxEncodedStartupConfig {
		return nativeStartupSecrets{}, fmt.Errorf("invalid startup config size")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nativeStartupSecrets{}, fmt.Errorf("decode startup config: %w", err)
	}
	if len(raw) > maxStartupConfigBytes {
		return nativeStartupSecrets{}, fmt.Errorf("invalid startup config size")
	}
	var secrets nativeStartupSecrets
	if err := json.Unmarshal(raw, &secrets); err != nil {
		return nativeStartupSecrets{}, fmt.Errorf("parse startup config: %w", err)
	}
	return secrets, nil
}

func normalizeBooleanFlagArgs(args []string, flagName string) []string {
	result := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == flagName && i+1 < len(args) {
			value := strings.ToLower(strings.TrimSpace(args[i+1]))
			if value == "true" || value == "false" {
				result = append(result, flagName+"="+value)
				i++
				continue
			}
		}
		result = append(result, args[i])
	}
	return result
}

// The Windows service sends this only after it has secured the active private hotspot.
var activateMobileHost = make(chan struct{}, 1)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--sharing-guard" {
		if runSharingGuard() != nil {
			fmt.Fprintln(os.Stderr, "SHARING_GUARD_V1|failed")
			os.Exit(1)
		}
		fmt.Fprintln(os.Stdout, "SHARING_GUARD_V1|ok")
		return
	}
	if printRuntimeInfo() {
		return
	}
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	configurePlatformLogs()
	os.Args = normalizeBooleanFlagArgs(os.Args, "-turn-stream-first")
	os.Args = normalizeBooleanFlagArgs(os.Args, "-rt-masque")
	os.Args = normalizeBooleanFlagArgs(os.Args, "-rt-masque-accept-tos")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Сигналы
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go runNativeShutdownGuard(ctx, cancel, sig, os.Exit, 1250*time.Millisecond)

	var pauseFlag int32
	var activeDispatcher atomic.Pointer[Dispatcher]
	var transportLifecycleMu sync.Mutex
	transportSleeping := false
	var transportSleepTimer *time.Timer
	var transportSleepGeneration uint64
	// Called only with transportLifecycleMu held. A stale timer must never
	// put a woken device or an explicitly held connection back to sleep.
	cancelTransportSleepTimer := func() {
		transportSleepGeneration++
		if transportSleepTimer != nil {
			transportSleepTimer.Stop()
			transportSleepTimer = nil
		}
	}
	startupConfigCh := make(chan nativeStartupConfigResult, 1)

	var connectionController atomic.Pointer[connectionPolicy]
	connectionController.Store(newConnectionPolicy("", false))
	// STDIN для конфигурации запуска и команд управления жизненным циклом.
	// Секреты запуска не передаются через argv/environment.
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 4096), 48*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			deviceSleepCommand := line == "DEVICE_SLEEP" || line == "DEVICE_SLEEP_HOLD" ||
				line == "DEVICE_SLEEP_STARTUP" || line == "DEVICE_WAKE"
			if controller := connectionController.Load(); controller != nil && !deviceSleepCommand {
				controller.command(line)
			}
			switch {
			case runtime.GOOS == "windows" && line == "MOBILE_HOST_ACTIVATE":
				select {
				case activateMobileHost <- struct{}{}:
				default:
				}
			case line == "CONNECTION_NETWORK" || line == "CONNECTION_OFFLINE":
			case line == "CONNECTION_ONLINE" || line == "CONNECTION_RECOVERED":
				transportLifecycleMu.Lock()
				if dispatcher := activeDispatcher.Load(); dispatcher != nil && !transportSleeping {
					dispatcher.noteDeviceWake(time.Now())
				}
				transportLifecycleMu.Unlock()
			case strings.HasPrefix(line, startupConfigPrefix):
				secrets, err := decodeNativeStartupSecrets(strings.TrimPrefix(line, startupConfigPrefix))
				select {
				case startupConfigCh <- nativeStartupConfigResult{secrets: secrets, err: err}:
				default:
					log.Printf("[STDIN] Повторная конфигурация запуска проигнорирована")
				}
			case line == "PAUSE":
				log.Printf("[STDIN] Команда PAUSE")
				atomic.StoreInt32(&pauseFlag, 1)
			case line == "RESUME":
				log.Printf("[STDIN] Команда RESUME")
				atomic.StoreInt32(&pauseFlag, 0)
			case line == "DEVICE_SLEEP":
				transportLifecycleMu.Lock()
				cancelTransportSleepTimer()
				connectionController.Load().command(line)
				transportSleeping = true
				if dispatcher := activeDispatcher.Load(); dispatcher != nil {
					dispatcher.noteDeviceSleep()
				}
				transportLifecycleMu.Unlock()
				log.Printf("[STDIN] Экран выключен, контроль сетевых тайм-аутов приостановлен")
			case line == "DEVICE_SLEEP_HOLD" || line == "DEVICE_SLEEP_STARTUP":
				transportLifecycleMu.Lock()
				cancelTransportSleepTimer()
				connectionController.Load().command(line)
				wasSleeping := transportSleeping
				transportSleeping = false
				if dispatcher := activeDispatcher.Load(); dispatcher != nil && wasSleeping {
					dispatcher.noteDeviceWake(time.Now())
				}
				if line == "DEVICE_SLEEP_STARTUP" {
					generation := transportSleepGeneration
					transportSleepTimer = time.AfterFunc(connectionScreenOffStartupWindow, func() {
						transportLifecycleMu.Lock()
						defer transportLifecycleMu.Unlock()
						if generation != transportSleepGeneration {
							return
						}
						transportSleepTimer = nil
						transportSleeping = true
						connectionController.Load().command("DEVICE_SLEEP")
						if dispatcher := activeDispatcher.Load(); dispatcher != nil {
							dispatcher.noteDeviceSleep()
						}
						log.Print("[STDIN] Окно запуска во сне завершено; обычная политика сна восстановлена")
					})
				}
				transportLifecycleMu.Unlock()
				if line == "DEVICE_SLEEP_STARTUP" {
					log.Print("[STDIN] Экран выключен; короткое окно запуска транспорта без постоянного удержания")
				} else {
					log.Print("[STDIN] Экран выключен; удержание и восстановление каналов продолжаются")
				}
			case line == "DEVICE_WAKE":
				transportLifecycleMu.Lock()
				cancelTransportSleepTimer()
				connectionController.Load().command(line)
				transportSleeping = false
				if dispatcher := activeDispatcher.Load(); dispatcher != nil {
					dispatcher.noteDeviceWake(time.Now())
				}
				transportLifecycleMu.Unlock()
				log.Printf("[STDIN] Экран включён, отправлена немедленная проверка каналов")
			case line == "STOP":
				log.Printf("[STDIN] Команда STOP")
				cancel()
				return
			default:
				log.Printf("[STDIN] Неизвестная команда проигнорирована")
			}
		}
		platformStdinClosed(cancel)
	}()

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
	configFirstStart := flag.Bool(
		"config-first-start",
		false,
		"дождаться GETCONF перед запуском остальных воркеров",
	)
	experiment := flag.String("transport-experiment", experimentAuto, "transport compatibility: auto|standard")
	metrics := flag.Bool("transport-metrics", false, "обезличенные метрики очередей и порядка пакетов")
	deviceID := flag.String("device-id", "unknown", "уникальный ID устройства")
	deviceInfo := flag.String("device-info", "", "JSON с безопасной информацией об устройстве")
	transportSessionFlag := flag.String("transport-session", "", "поколение текущего запуска транспорта")
	connPassword := flag.String("password", "", "пароль подключения")
	vkTeams := flag.Bool("vk-teams", true, "гостевой доступ ВК Teams без аккаунта и хешей")
	connectionUDPBackoff := flag.Int("connection-udp-backoff", 0, "пауза после недавнего отказа UDP, секунды")
	turnStreamFirst := flag.Bool(
		"turn-stream-first",
		false,
		"использовать только TURN/TLS, TURN/TCP и MASQUE HTTP/2",
	)
	turnSNI := flag.String(
		"turn-sni",
		"",
		"SNI белого списка для TURN/TLS (используется только внешним TLS-соединением)",
	)
	rtMasque := flag.Bool(
		"rt-masque",
		false,
		"резерв WARP CONNECT-IP по разрешённым протоколам HTTP/2 и HTTP/3",
	)
	rtMasqueConfig := flag.String(
		"rt-masque-config",
		"",
		"путь к приватной конфигурации enrollment WARP MASQUE",
	)
	rtMasqueAcceptTOS := flag.Bool(
		"rt-masque-accept-tos",
		false,
		"пользователь подтвердил условия Cloudflare для первой регистрации WARP",
	)
	warpAPIRelay := flag.String(
		"warp-api-relay",
		"",
		"локальный loopback-выход только для регистрации WARP API",
	)
	startupConfigStdin := flag.Bool(
		"startup-config-stdin",
		false,
		"получить секретные параметры запуска из stdin",
	)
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
	dnsProbeHost = "u.myteam.vmailru.net"
	setupPlatformNetwork()
	transportMetricsEnabled = *metrics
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
	if err := preparePlatformNetwork(); err != nil {
		log.Fatal("[UNDERLAY] Physical network unavailable")
	}
	if err := configurePlatformRouting(startupSecrets.Routing); err != nil {
		log.Fatal("VPN_ERROR|routing")
	}
	normalizedClientMode := strings.ToLower(strings.TrimSpace(*clientMode))
	if err := validatePlatformWGEndpoint(*listen); err != nil && normalizedClientMode == "vpn" {
		log.Fatal(err)
	}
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

	// WRAP key
	wrapKey, err := proto.DeriveWrapKey(*connPassword)
	if err != nil {
		log.Fatalf("[КЛИЕНТ] WRAP key derive: %v", err)
	}

	// Лимит воркеров
	if *numW > maxClientWorkers {
		*numW = maxClientWorkers
	}
	if *numW < workersPerGroup {
		*numW = workersPerGroup
	}
	*numW = (*numW / workersPerGroup) * workersPerGroup
	useConfigFirstStart := true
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
	}

	tp.NoUDP = *turnStreamFirst
	{
		tp.Auto = connectionController.Load()
		tp.Auto.configure("", *turnStreamFirst)
		tp.Auto.deferUDP(time.Duration(max(0, min(300, *connectionUDPBackoff))) * time.Second)
		transportLifecycleMu.Lock()
		if transportSleeping {
			tp.Auto.command("DEVICE_SLEEP")
		}
		if atomic.LoadInt32(&pauseFlag) != 0 {
			tp.Auto.command("PAUSE")
		}
		connectionController.Store(tp.Auto)
		transportLifecycleMu.Unlock()
	}
	// Слушаем локально с ожиданием (если старый процесс еще не убит Parent Watcher'ом)
	var localConn net.PacketConn
	actualListenAddr := *listen
	for i := 0; localConn == nil && i < 5; i++ {
		localConn, err = net.ListenPacket("udp", actualListenAddr)
		if err == nil {
			break
		}
		log.Printf("[ОЖИДАНИЕ] Порт %s занят (возможно, старый процесс завершается). Жду... (%d/5)", actualListenAddr, i+1)
		time.Sleep(1 * time.Second)
	}

	if err != nil {
		log.Printf("[АВТО-ПОРТ] Порт %s всё ещё занят. Пробую случайный динамический порт...", actualListenAddr)
		actualListenAddr = "127.0.0.1:0"
		localConn, err = net.ListenPacket("udp", actualListenAddr)
		if err != nil {
			log.Fatalf("[ФАТАЛ] Ошибка бинда динамического порта: %v", err)
		}
	}
	if uc, ok := localConn.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(socketBufSize)
		_ = uc.SetWriteBuffer(socketBufSize)
	}
	stopLocalConn := context.AfterFunc(ctx, func() { _ = localConn.Close() })
	defer stopLocalConn()

	_, localPort, _ := net.SplitHostPort(localConn.LocalAddr().String())
	if localPort == "" {
		localPort = "9000"
	}

	numGroups := *numW / workersPerGroup

	wrapStatus := "OFF"
	if len(wrapKey) == proto.WrapKeyLen {
		wrapStatus = "ON (password HKDF + RTP obfs)"
	}

	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")
	log.Printf("[КЛИЕНТ] Воркеров: %d (групп: %d, по %d)", *numW, numGroups, workersPerGroup)
	log.Print("[КЛИЕНТ] ВК Teams: гостевой доступ; хеши и личный аккаунт не используются")
	log.Printf("[КЛИЕНТ] Слушаю: %s | Пир: %s", *listen, cleanPeerAddr)
	log.Printf("[КЛИЕНТ] Протокол: UDP")
	log.Printf("[КЛИЕНТ] WRAP: %s", wrapStatus)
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

	var localPackets relayPacketIO = localConn
	var wireguardBind conn.Bind
	// Keep the selected port reserved for the advertised endpoint. On Windows
	// the peer lives inside this process; exchanging these packets needs no OS routing.
	if addr, parseErr := netip.ParseAddrPort(localConn.LocalAddr().String()); runtime.GOOS == "windows" && parseErr == nil && addr.Addr().IsLoopback() {
		relay := newEmbeddedRelay(ctx, addr)
		localPackets, wireguardBind = relay, relay
	} else {
		wireguardBind = conn.NewDefaultBind()
	}
	disp := NewDispatcher(ctx, localPackets, stats, *experiment)
	configurePlatformTelemetry(disp, *numW)
	disp.setUnansweredUserTrafficHealthEnabled(normalizedClientMode == "vpn")
	transportLifecycleMu.Lock()
	activeDispatcher.Store(disp)
	if transportSleeping {
		disp.noteDeviceSleep()
	}
	transportLifecycleMu.Unlock()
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
			finalConf := rawConf
			if !strings.Contains(finalConf, "MTU =") {
				lines := strings.Split(finalConf, "\n")
				var newLines []string
				for _, line := range lines {
					newLines = append(newLines, line)
					if strings.TrimSpace(line) == "[Interface]" {
						newLines = append(newLines, "MTU = 1280")
					}
				}
				finalConf = strings.Join(newLines, "\n")
			}
			if normalizedClientMode == "auto" || normalizedClientMode == "socks5" || normalizedClientMode == "http" {
				wgDevice, tunnelNetwork, err := startSocksWireGuard(finalConf, wireguardBind, stats)
				if err != nil {
					log.Printf("PROXY_ERROR|Не удалось запустить userspace WireGuard: %v", err)
					cancel()
					return
				}
				defer wgDevice.Close()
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
				err = runUnifiedProxyServer(
					ctx,
					normalizedClientMode,
					listenAddresses,
					netstackSocksDialer{network: tunnelNetwork},
					authEnabled,
					startupSecrets.SocksUsername,
					startupSecrets.SocksPassword,
					*socksUDP || normalizedClientMode == "auto",
					*proxyAllowedCIDR,
					func(addresses []string) {
						log.Printf(
							"PROXY_READY|%s|%s|udp=%t|auth=%t",
							normalizedClientMode,
							strings.Join(addresses, ","),
							*socksUDP || normalizedClientMode == "auto",
							authEnabled,
						)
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
				return
			}
			if err := runPlatformVPN(ctx, finalConf, localConn.LocalAddr().String(), wireguardBind, stats); err != nil && ctx.Err() == nil {
				log.Println("VPN_ERROR|runtime")
				cancel()
			}
		case <-ctx.Done():
		}
	}()

	var wg sync.WaitGroup
	workerIDCounter := 1
	startInterval := workerStartInterval(*turnStreamFirst)
	workerStarts := newStartPacer(startInterval)
	credentialRequests := newCredentialRequestGate(credentialRequestCooldown)
	configStartGate := newConfigFirstStartGate(useConfigFirstStart)
	primaryCredentialsReady := make(chan struct{})
	log.Printf(
		"[КЛИЕНТ] Быстрый запуск: новый воркер каждые %v, запросы реквизитов последовательные",
		startInterval,
	)
	log.Printf("[ВК Teams] Гостевых групп: %d; до %d потоков на группу", numGroups, workersPerGroup)

	for g := 0; g < numGroups; g++ {
		isFirst := (g == 0)
		var waitForPrimaryCredentials <-chan struct{}
		var signalPrimaryCredentials chan<- struct{}
		if isFirst {
			signalPrimaryCredentials = primaryCredentialsReady
		} else {
			waitForPrimaryCredentials = primaryCredentialsReady
		}

		ids := make([]int, workersPerGroup)
		for i := range ids {
			ids[i] = workerIDCounter
			workerIDCounter++
		}

		gID := g + 1
		var cc chan<- string
		if isFirst {
			cc = configCh
		}

		wg.Add(1)
		go func(
			groupID int,
			isFirstGroup bool,
			configChan chan<- string,
			workerIds []int,
			waitPrimary <-chan struct{},
			signalPrimary chan<- struct{},
		) {
			defer wg.Done()
			WorkerGroup(ctx, cancel, groupID, tp, peer, disp, localPort,
				isFirstGroup, configChan, workerIds, *numW, &pauseFlag,
				*deviceID, *connPassword, *deviceInfo, transportSession, stats, *turnStreamFirst,
				configStartGate, workerStarts, credentialRequests, waitPrimary, signalPrimary)
		}(gID, isFirst, cc, ids, waitForPrimaryCredentials, signalPrimaryCredentials)
	}

	wg.Wait()
	close(configCh)
	<-configDone
	log.Println("[КЛИЕНТ] Все воркеры завершены")
}

func newTransportSession() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err == nil {
		return hex.EncodeToString(value[:])
	}
	return fmt.Sprintf("fallback-%d-%d", time.Now().UnixNano(), os.Getpid())
}

func normalizeTransportSession(value string) string {
	value = strings.TrimSpace(value)
	if len(value) < 16 || len(value) > 64 {
		return ""
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			char == '-' || char == '_' {
			continue
		}
		return ""
	}
	return value
}
