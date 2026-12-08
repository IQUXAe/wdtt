package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"wdtt.local/proto"
)

const (
	wdttServerVersion     = "22"
	wgIfaceName           = "wdtt0"
	wgServerAddr          = "10.66.66.1"
	wgServerCIDR          = wgServerAddr + "/24"
	defaultInternalWGPort = 56001
	defaultDNS            = "1.1.1.1"
	wgMTU                 = 1280
	keepalive             = 25
	clientIdleTimeout     = 90 * time.Second
	multipathRelayChunk   = 16
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println(wdttServerVersion)
		return
	}

	listen := flag.String("listen", "0.0.0.0:56000", "UDP адрес транспорта")
	wgPort := flag.Int("wg-port", defaultInternalWGPort, "WireGuard UDP порт")
	configDir := flag.String("config-dir", "/etc/wdtt", "директория конфигурации")
	mainPass := flag.String("password", "", "пароль владельца")
	dnsValue := flag.String("dns", "", "начальный DNS для WireGuard-клиентов; существующая база имеет приоритет")
	maxPasswordsFlag := flag.Int("max-passwords", defaultMaxGeneratedPasswords, "максимум активных сгенерированных паролей")
	maxWorkersFlag := flag.Int("max-workers-per-access", defaultMaxWorkersPerAccess, "максимум одновременных воркеров одного доступа; 0 отключает лимит")
	maxHandshakesFlag := flag.Int("max-handshakes", defaultMaxHandshakes, "максимум одновременных регистраций")
	handshakeRateFlag := flag.Float64("handshake-rate", defaultHandshakeRate, "допустимые регистрации в секунду")
	clientMbpsFlag := flag.Float64("max-client-mbps", defaultClientMbps, "общий лимит Мбит/с на один доступ; 0 отключает")
	wgBackendFlag := flag.String("wg-backend", "auto", "WireGuard backend: auto, kernel или userspace")
	networkCleanupFlag := flag.Bool("network-cleanup", false, "восстановить только подтверждённые сетевые изменения остановленного WDTT")
	manageInputFlag := flag.Bool("manage-input", false, "разрешить только UDP-порты этого WDTT в локальном firewall")
	flag.Parse()
	proto.MetricsEnabled.Store(os.Getenv("WDTT_TRANSPORT_METRICS") == "1")

	if *networkCleanupFlag {
		state, err := readServerNetworkLease(*configDir)
		if err != nil {
			log.Fatal("[NAT] Восстановление остановлено: ", err)
		}
		if state == nil {
			fmt.Println("WDTT_NETWORK_CLEANUP=ok")
			return
		}
		unlock, err := lockDatabaseWriter(*configDir)
		if err != nil {
			log.Fatal("[NAT] Восстановление остановлено: ", err)
		}
		defer unlock()
		if err := cleanupServerNetwork(*configDir); err != nil {
			log.Print("[NAT] Восстановление остановлено: ", err)
			os.Exit(1)
		}
		fmt.Println("WDTT_NETWORK_CLEANUP=ok")
		return
	}
	serverNetworkConfigDir = *configDir
	if *manageInputFlag {
		_, port, err := net.SplitHostPort(*listen)
		if err != nil {
			log.Fatal("[NAT] Некорректный адрес UDP для firewall")
		}
		listenPort, err := strconv.Atoi(port)
		if err != nil || listenPort < 1 || listenPort > 65535 || *wgPort < 1 || *wgPort > 65535 || listenPort == *wgPort {
			log.Fatal("[NAT] Некорректные UDP-порты firewall")
		}
		serverNetworkInputPorts = [2]int{listenPort, *wgPort}
	}

	if *maxPasswordsFlag < 1 {
		log.Printf("[DB] -max-passwords=%d некорректен, использую 1", *maxPasswordsFlag)
		maxGeneratedPasswords = 1
	} else if *maxPasswordsFlag > 500 {
		log.Printf("[DB] -max-passwords=%d слишком большой, ограничиваю до 500", *maxPasswordsFlag)
		maxGeneratedPasswords = 500
	} else {
		maxGeneratedPasswords = *maxPasswordsFlag
	}
	if *maxWorkersFlag < 0 || *maxWorkersFlag > 128 {
		log.Printf("[LIMIT] -max-workers-per-access=%d некорректен, использую %d", *maxWorkersFlag, defaultMaxWorkersPerAccess)
		*maxWorkersFlag = defaultMaxWorkersPerAccess
	}
	if *maxHandshakesFlag < 1 || *maxHandshakesFlag > 256 {
		log.Printf("[LIMIT] -max-handshakes=%d некорректен, использую %d", *maxHandshakesFlag, defaultMaxHandshakes)
		*maxHandshakesFlag = defaultMaxHandshakes
	}
	if *handshakeRateFlag < 1 || *handshakeRateFlag > 1000 {
		log.Printf("[LIMIT] -handshake-rate=%.1f некорректен, использую %.1f", *handshakeRateFlag, defaultHandshakeRate)
		*handshakeRateFlag = defaultHandshakeRate
	}
	if *clientMbpsFlag < 0 || *clientMbpsFlag > 1000 {
		log.Printf("[LIMIT] -max-client-mbps=%.1f некорректен, использую %.1f", *clientMbpsFlag, defaultClientMbps)
		*clientMbpsFlag = defaultClientMbps
	}
	configureAccessRuntime(*maxWorkersFlag, *clientMbpsFlag)
	configureHandshakeLimits(*maxHandshakesFlag, *handshakeRateFlag)

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	log.Println("══════════════════════════════════════════")
	log.Println("   WDTT Server v2 (Multi-User)")
	log.Println("══════════════════════════════════════════")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		cancel()
		time.Sleep(30 * time.Second) // Allow owned network cleanup; a crash keeps its journal for recovery.
		os.Exit(0)
	}()

	unlockDatabase, err := lockDatabaseWriter(*configDir)
	if err != nil {
		log.Fatalf("[DB] Безопасный запуск остановлен: %v", err)
	}
	defer unlockDatabase()
	if err := cleanupServerNetwork(*configDir); err != nil {
		log.Fatalf("[NAT] Прежняя сеть требует безопасного восстановления: %v", err)
	}
	if err := initDB(*configDir, *mainPass, *dnsValue); err != nil {
		log.Fatalf("[DB] Безопасный запуск остановлен: %v", err)
	}

	keys, err := loadOrGenerateKeys(*configDir)
	if err != nil {
		log.Fatalf("[WG] Ключи: %v", err)
	}

	// Host-wide TCP/UDP tuning belongs to the server operator. Do not change
	// another service's congestion control or socket defaults.
	wgDev, err := startWGBackend(*wgBackendFlag, keys, *wgPort, *configDir)
	if err != nil {
		log.Fatalf("[WG] Запуск: %v", err)
	}
	if removed := cleanupExpiredPasswords(wgDev); removed > 0 {
		log.Printf("[DB] Удалено истёкших паролей при старте: %d", removed)
	}
	syncPersistedPeersToWG(wgDev)
	defer func() {
		wgDev.Close()
		if state, err := readServerNetworkLease(*configDir); err != nil {
			log.Print("[NAT] Журнал восстановления сохранён: ", err)
		} else if state != nil {
			if err := localServerNetwork().cleanupNetworkLease(*configDir, state, true); err != nil {
				log.Print("[NAT] Журнал восстановления сохранён: ", err)
			}
		}
	}()

	go statsLoop(ctx, *configDir)
	go systemMetricsLoop(ctx)
	go expiredPasswordJanitor(ctx, wgDev)

	addr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatalf("[UDP] %v", err)
	}
	if serverWrapKeys.Count() == 0 {
		log.Fatalf("[WRAP] нет активных паролей для WRAP")
	}

	listener, err := listenWrapped(addr, serverWrapKeys)
	if err != nil {
		log.Fatalf("[WRAP] %v", err)
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })

	wgEndpoint := fmt.Sprintf("127.0.0.1:%d", *wgPort)
	log.Printf("   UDP: %s | WG: %s | NAT: %s", *listen, wgEndpoint, natType)
	log.Printf("   OBFS: RTP OPUS (control AEAD + data ChaCha20 XOR) | keys: %d", serverWrapKeys.Count())
	log.Println("[SERVER] Готов")

	var wg sync.WaitGroup
	for {
		pc, remoteAddr, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			default:
			}
			continue
		}
		wg.Add(1)
		go func(conn net.PacketConn, remote net.Addr) {
			defer wg.Done()
			defer conn.Close()
			handleConn(ctx, conn, remote, wgEndpoint, wgDev, keys)
		}(pc, remoteAddr)
	}
}

func listenWrapped(addr *net.UDPAddr, keys *wrapKeyStore) (*opportunisticUDPListener, error) {
	if keys == nil || keys.Count() == 0 {
		return nil, errors.New("wrap: no active keys")
	}
	listenConfig := opportunisticUDPListenConfig{
		Backlog:         4096,
		AcceptFilter:    proto.IsControlPacket,
		ReadBufferSize:  16 * 1024 * 1024,
		WriteBufferSize: 16 * 1024 * 1024,
		ReadBatchSize:   opportunisticUDPDefaultReadBatchSize,
		WriteBatchSize:  opportunisticUDPDefaultWriteBatchSize,
		WriteQueueSize:  opportunisticUDPDefaultWriteQueueSize,
	}
	listener, err := listenOpportunisticUDP("udp", addr, listenConfig)
	if err != nil {
		return nil, fmt.Errorf("wrap: udp listen: %w", err)
	}
	log.Printf(
		"[UDP] ReadBatch=%d | WriteBatch=opportunistic/%d | queue=%d",
		listenConfig.ReadBatchSize,
		listenConfig.WriteBatchSize,
		listenConfig.WriteQueueSize,
	)
	return listener, nil
}
