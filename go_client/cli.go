package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type clientCLIOptions struct {
	turnHost             string
	turnPort             string
	listen               string
	link                 string
	peerAddr             string
	obfsKey              string
	serverPub            string
	clientPriv           string
	clientAddr           string
	dns                  string
	mtu                  int
	numWorkers           int
	experiment           string
	metrics              bool
	transportSession     string
	connectionUDPBackoff int
	turnStreamFirst      bool
	turnSNI              string
	rtMasque             bool
	rtMasqueConfig       string
	rtMasqueAcceptTOS    bool
	warpAPIRelay         string
	startupConfigStdin   bool
	clientMode           string
	proxyListen          string
	proxyExtraListen     string
	proxyAuth            bool
	socksListen          string
	socksUDP             bool
	socksAuth            bool
	httpListen           string
	httpAuth             bool
	proxyAllowedCIDR     string
}

var booleanFlagNames = []string{
	"-turn-stream-first",
	"-rt-masque",
	"-rt-masque-accept-tos",
	"-transport-metrics",
	"-vk-teams",
	"-startup-config-stdin",
	"-proxy-auth",
	"-socks-udp",
	"-socks-auth",
	"-http-auth",
}

func parseClientCLIOptions() clientCLIOptions {
	for _, flagName := range booleanFlagNames {
		os.Args = normalizeBooleanFlagArgs(os.Args, flagName)
	}
	var opts clientCLIOptions
	flag.StringVar(&opts.turnHost, "turn", "", "переопределить IP TURN")
	flag.StringVar(&opts.turnPort, "port", "", "переопределить порт TURN")
	flag.StringVar(&opts.listen, "listen", "127.0.0.1:9000", "локальный адрес")
	flag.StringVar(&opts.link, "link", "", "ссылка подключения wdtt://...")
	flag.StringVar(&opts.peerAddr, "peer", "", "адрес:порт сервера (переопределяет хост из ссылки)")
	flag.StringVar(&opts.obfsKey, "obfs-key", "", "ключ обфускации RTP (32 байта base64/hex)")
	flag.StringVar(&opts.serverPub, "server-pub", "", "публичный ключ WireGuard сервера")
	flag.StringVar(&opts.clientPriv, "client-priv", "", "приватный ключ WireGuard клиента")
	flag.StringVar(&opts.clientAddr, "client-addr", "", "IPv4 адрес клиента в туннеле (например 10.66.66.2/32)")
	flag.StringVar(&opts.dns, "dns", "", "DNS для WireGuard (динамическая настройка клиента)")
	flag.IntVar(&opts.mtu, "mtu", 0, "MTU для WireGuard (динамическая настройка клиента)")
	flag.IntVar(&opts.numWorkers, "n", 18, "количество воркеров (кратно 9)")
	flag.StringVar(&opts.experiment, "transport-experiment", experimentAuto, "transport compatibility: auto|standard")
	flag.BoolVar(&opts.metrics, "transport-metrics", false, "обезличенные метрики очередей и порядка пакетов")
	flag.StringVar(&opts.transportSession, "transport-session", "", "поколение текущего запуска транспорта")
	vkTeams := flag.Bool("vk-teams", true, "гостевой доступ ВК Teams без аккаунта и хешей")
	flag.IntVar(&opts.connectionUDPBackoff, "connection-udp-backoff", 0, "пауза после недавнего отказа UDP, секунды")
	flag.BoolVar(&opts.turnStreamFirst, "turn-stream-first", false, "использовать только TURN/TLS, TURN/TCP и MASQUE HTTP/2")
	flag.StringVar(&opts.turnSNI, "turn-sni", "", "SNI белого списка для TURN/TLS (используется только внешним TLS-соединением)")
	flag.BoolVar(&opts.rtMasque, "rt-masque", false, "резерв WARP CONNECT-IP по разрешённым протоколам HTTP/2 и HTTP/3")
	flag.StringVar(&opts.rtMasqueConfig, "rt-masque-config", "", "путь к приватной конфигурации enrollment WARP MASQUE")
	flag.BoolVar(&opts.rtMasqueAcceptTOS, "rt-masque-accept-tos", false, "пользователь подтвердил условия Cloudflare для первой регистрации WARP")
	flag.StringVar(&opts.warpAPIRelay, "warp-api-relay", "", "локальный loopback-выход только для регистрации WARP API")
	flag.BoolVar(&opts.startupConfigStdin, "startup-config-stdin", false, "получить секретные параметры запуска из stdin")
	flag.StringVar(&opts.clientMode, "mode", "vpn", "режим выхода: vpn, auto, socks5 или http")
	flag.StringVar(&opts.proxyListen, "proxy-listen", "127.0.0.1:1080", "основной адрес автоматического прокси")
	flag.StringVar(&opts.proxyExtraListen, "proxy-extra-listen", "", "дополнительный точный IPv4-адрес прокси")
	flag.BoolVar(&opts.proxyAuth, "proxy-auth", false, "требовать логин и пароль автоматического прокси из stdin")
	flag.StringVar(&opts.socksListen, "socks-listen", "127.0.0.1:1080", "локальный адрес SOCKS5")
	flag.BoolVar(&opts.socksUDP, "socks-udp", true, "разрешить SOCKS5 UDP ASSOCIATE")
	flag.BoolVar(&opts.socksAuth, "socks-auth", false, "требовать логин и пароль SOCKS5 из stdin")
	flag.StringVar(&opts.httpListen, "http-listen", "127.0.0.1:8080", "локальный адрес HTTP CONNECT")
	flag.BoolVar(&opts.httpAuth, "http-auth", false, "требовать логин и пароль HTTP-прокси из stdin")
	flag.StringVar(&opts.proxyAllowedCIDR, "proxy-allow-cidr", "", "разрешённая подсеть клиента для LAN-прокси")
	flag.Parse()
	_ = vkTeams
	opts.clientMode = strings.ToLower(strings.TrimSpace(opts.clientMode))
	if opts.numWorkers > maxClientWorkers {
		opts.numWorkers = maxClientWorkers
	}
	if opts.numWorkers < workersPerGroup {
		opts.numWorkers = workersPerGroup
	}
	opts.numWorkers = (opts.numWorkers / workersPerGroup) * workersPerGroup
	return opts
}

func validateProxyModeOptions(opts clientCLIOptions, secrets nativeStartupSecrets) {
	if opts.clientMode != "vpn" && opts.clientMode != "auto" && opts.clientMode != "socks5" && opts.clientMode != "http" {
		log.Fatal("[КЛИЕНТ] Режим должен быть vpn, auto, socks5 или http")
	}
	if opts.clientMode == "vpn" {
		return
	}
	primaryListen, authEnabled := selectProxyListenAndAuth(opts)
	listenAddresses := []string{primaryListen}
	if strings.TrimSpace(opts.proxyExtraListen) != "" {
		listenAddresses = append(listenAddresses, opts.proxyExtraListen)
	}
	if _, _, err := validateProxyListenAddresses(listenAddresses, opts.proxyAllowedCIDR, authEnabled); err != nil {
		log.Fatalf("[ПРОКСИ] %v", err)
	}
	if authEnabled && (secrets.SocksUsername == "" || secrets.SocksPassword == "") {
		log.Fatal("[ПРОКСИ] Включена аутентификация, но логин или пароль отсутствует")
	}
}

func selectProxyListenAndAuth(opts clientCLIOptions) (string, bool) {
	switch opts.clientMode {
	case "socks5":
		return opts.socksListen, opts.socksAuth
	case "http":
		return opts.httpListen, opts.httpAuth
	default:
		return opts.proxyListen, opts.proxyAuth
	}
}

func initTeamsGuestStore(secrets nativeStartupSecrets, fromStdin bool) func() {
	teamsStorePath := secrets.TeamsStore
	teamsStoreKey := secrets.TeamsKey
	cleanup := func() {}
	if teamsStorePath == "" && teamsStoreKey == "" && !fromStdin {
		tempDir, tempErr := os.MkdirTemp("", "wdtt-teams-*")
		if tempErr != nil {
			log.Fatal("[ВК Teams] Не удалось создать временное хранилище")
		}
		cleanup = func() { _ = os.RemoveAll(tempDir) }
		var rawKey [32]byte
		if _, randErr := rand.Read(rawKey[:]); randErr != nil {
			cleanup()
			log.Fatal("[ВК Teams] Не удалось инициализировать ключ хранилища")
		}
		teamsStorePath = tempDir + string(os.PathSeparator) + "guest.enc"
		teamsStoreKey = base64.RawURLEncoding.EncodeToString(rawKey[:])
	}
	var err error
	activeTeams, err = newTeamsProvider(teamsStorePath, teamsStoreKey, secrets.TeamsRetryPending)
	if err != nil {
		cleanup()
		log.Fatal("[ВК Teams] Не удалось открыть защищённое хранилище")
	}
	log.Print("[ВК] Режим: Без аккаунта · ВК Teams")
	return cleanup
}

func initMasqueManager(ctx context.Context, opts clientCLIOptions, turnSNI string) *warpMasqueManager {
	if !opts.rtMasque {
		return nil
	}
	if err := configureWarpAPIRelay(opts.warpAPIRelay); err != nil {
		log.Printf("[MASQUE] Локальный выход для регистрации WARP отклонён: %v; продолжаем прямые попытки", err)
	}
	masqueManager, err := newWarpMasqueManager(ctx, opts.rtMasqueConfig, turnSNI, opts.rtMasqueAcceptTOS)
	if err != nil {
		log.Printf("[MASQUE] Не удалось подготовить резерв: %v; подключение без MASQUE остаётся доступно", err)
		return nil
	}
	masqueManager.singleEnrollment = true
	if opts.turnStreamFirst {
		log.Print("[MASQUE] Включён резерв: только HTTP/2 (TCP/443); HTTP/3 запрещён режимом TCP/TLS")
	} else {
		log.Print("[MASQUE] Включён резерв: доступны HTTP/2 (TCP/443) и HTTP/3 (QUIC/443)")
	}
	return masqueManager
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

func runLocalProxyMode(
	ctx context.Context,
	cancel context.CancelFunc,
	opts clientCLIOptions,
	finalConf string,
	secrets nativeStartupSecrets,
) {
	wgDevice, tunnelNetwork, err := startSocksWireGuard(finalConf, conn.NewDefaultBind())
	if err != nil {
		log.Printf("PROXY_ERROR|Не удалось запустить userspace WireGuard: %v", err)
		cancel()
		return
	}
	defer wgDevice.Close()

	primaryListen, authEnabled := selectProxyListenAndAuth(opts)
	listenAddresses := []string{primaryListen}
	if strings.TrimSpace(opts.proxyExtraListen) != "" {
		listenAddresses = append(listenAddresses, opts.proxyExtraListen)
	}
	udpEnabled := opts.socksUDP || opts.clientMode == "auto"
	err = runUnifiedProxyServer(
		ctx, opts.clientMode, listenAddresses, netstackSocksDialer{network: tunnelNetwork},
		authEnabled, secrets.SocksUsername, secrets.SocksPassword, udpEnabled, opts.proxyAllowedCIDR,
		func(addresses []string) {
			log.Printf("PROXY_READY|%s|%s|udp=%t|auth=%t", opts.clientMode, strings.Join(addresses, ","), udpEnabled, authEnabled)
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

func monitorParentProcess(ctx context.Context, cancel context.CancelFunc) {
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
				select {
				case <-ctx.Done():
				case <-time.After(1250 * time.Millisecond):
				}
				time.Sleep(1250 * time.Millisecond)
				os.Exit(0)
			}
		}
	}
}
