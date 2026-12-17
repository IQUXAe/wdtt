package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"wdtt.local/proto"
)

const (
	wdttServerVersion     = "23"
	wgIfaceName           = "wdtt0"
	wgServerAddr          = "10.66.66.1"
	wgServerCIDR          = wgServerAddr + "/24"
	defaultInternalWGPort = 56001
	clientIdleTimeout     = 90 * time.Second
)

func handleServerCLISubcommand() bool {
	if len(os.Args) <= 1 {
		return false
	}
	switch os.Args[1] {
	case "--version", "-version":
		fmt.Println(wdttServerVersion)
		return true
	case "init", "add-peer", "del-peer", "list-peers":
		if err := runServerSubcommand(os.Args[1], os.Args[2:], os.Stdout); err != nil {
			log.Fatalf("[CLI] %v", err)
		}
		return true
	}
	return false
}

func main() {
	if handleServerCLISubcommand() {
		return
	}

	configPath := flag.String("config", defaultConfigPath, "путь к config.json")
	networkCleanupFlag := flag.Bool("network-cleanup", false, "восстановить только подтверждённые сетевые изменения остановленного WDTT")
	flag.Parse()
	proto.MetricsEnabled.Store(os.Getenv("WDTT_TRANSPORT_METRICS") == "1")

	configDir := filepath.Dir(*configPath)
	if *networkCleanupFlag {
		if err := runNetworkCleanup(configDir); err != nil {
			log.Print("[NAT] Восстановление остановлено: ", err)
			os.Exit(1)
		}
		fmt.Println("WDTT_NETWORK_CLEANUP=ok")
		return
	}

	cfg, obfsKey := mustLoadServerStartup(*configPath)
	defer proto.ZeroBytes(obfsKey)

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	log.Println("══════════════════════════════════════════")
	log.Println("   WDTT Server (Static Key)")
	log.Println("══════════════════════════════════════════")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	setupSignalHandlers(cancel, done, configDir)

	runServer(ctx, *configPath, configDir, cfg, obfsKey)
}

func mustLoadServerStartup(configPath string) (*ServerConfig, []byte) {
	cfg, err := loadServerConfig(configPath)
	if err != nil {
		log.Fatalf("[CONFIG] Не удалось загрузить %s: %v", configPath, err)
	}
	obfsKey, err := proto.ParseObfsKey(cfg.ObfsKey)
	if err != nil {
		log.Fatalf("[CONFIG] Некорректный obfs_key: %v", err)
	}
	serverNetworkConfigDir = filepath.Dir(configPath)
	if cfg.ManageInput {
		listenPort, err := parseListenPort(cfg.Listen)
		if err != nil || listenPort == cfg.WGPort {
			log.Fatal("[NAT] Некорректные UDP-порты firewall (listen и wg_port должны отличаться)")
		}
		serverNetworkInputPorts = [2]int{listenPort, cfg.WGPort}
	}
	return cfg, obfsKey
}

func runServer(ctx context.Context, configPath, configDir string, cfg *ServerConfig, obfsKey []byte) {
	unlockConfig, err := lockConfigDir(configDir)
	if err != nil {
		log.Fatalf("[CONFIG] Безопасный запуск остановлен: %v", err)
	}
	defer unlockConfig()

	if err := cleanupServerNetwork(configDir); err != nil {
		log.Fatalf("[NAT] Прежняя сеть требует безопасного восстановления: %v", err)
	}

	wgDev, err := startWGBackend(cfg.WGBackend, cfg.ServerPrivateKey, cfg.WGPort, cfg.WGMTU, configDir)
	if err != nil {
		log.Fatalf("[WG] Запуск: %v", err)
	}
	defer cleanupWGAndNetwork(wgDev, configDir)

	var wgReloadMu sync.Mutex
	appliedPeers := syncPeersToWG(wgDev, cfg.Peers, nil)
	startReloadHandler(ctx, configPath, cfg, wgDev, &wgReloadMu, &appliedPeers)
	go statsLoop(ctx)

	addr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		log.Fatalf("[UDP] %v", err)
	}
	listener, err := listenWrapped(addr)
	if err != nil {
		log.Fatalf("[WRAP] %v", err)
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })

	wgEndpoint := fmt.Sprintf("127.0.0.1:%d", cfg.WGPort)
	log.Printf("   UDP: %s | WG: %s (MTU=%d) | NAT: %s | Peers: %d", cfg.Listen, wgEndpoint, cfg.WGMTU, natType, len(cfg.Peers))
	log.Println("[SERVER] Готов")
	acceptClientLoop(ctx, listener, wgEndpoint, obfsKey)
}

func acceptClientLoop(ctx context.Context, listener *opportunisticUDPListener, wgEndpoint string, obfsKey []byte) {
	var wg sync.WaitGroup
	for {
		pc, remoteAddr, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return
			}
			continue
		}
		wg.Add(1)
		go func(conn net.PacketConn, remote net.Addr) {
			defer wg.Done()
			defer conn.Close()
			handleConn(ctx, conn, remote, wgEndpoint, obfsKey)
		}(pc, remoteAddr)
	}
}

func runNetworkCleanup(configDir string) error {
	state, err := readServerNetworkLease(configDir)
	if err != nil || state == nil {
		return err
	}
	unlock, err := lockConfigDir(configDir)
	if err != nil {
		return err
	}
	defer unlock()
	return cleanupServerNetwork(configDir)
}

func setupSignalHandlers(cancel context.CancelFunc, done <-chan struct{}, configDir string) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		select {
		case <-done:
			signal.Stop(sig)
			return
		case <-sig:
		}
		cancel()
		select {
		case <-done:
			signal.Stop(sig)
			return
		case <-time.After(30 * time.Second):
		}
		signal.Stop(sig)
		_ = runNetworkCleanup(configDir)
		os.Exit(1)
	}()
}

func startReloadHandler(
	ctx context.Context,
	configPath string,
	initialCfg *ServerConfig,
	wgDev wgDevice,
	mu *sync.Mutex,
	applied *map[string]PeerConfig,
) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	prevCfg := *initialCfg
	go func() {
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
			}
			reloaded, err := loadServerConfig(configPath)
			if err != nil {
				log.Printf("[RELOAD] Ошибка чтения %s: %v", configPath, err)
				continue
			}
			if configRequiresRestart(reloaded, &prevCfg) {
				log.Print("[RELOAD] Изменения listen/wg_port/wg_mtu/wg_backend/manage_input/ключей требуют перезапуска сервиса")
			}
			prevCfg = *reloaded
			mu.Lock()
			*applied = syncPeersToWG(wgDev, reloaded.Peers, *applied)
			mu.Unlock()
		}
	}()
}

func configRequiresRestart(next, prev *ServerConfig) bool {
	return next.Listen != prev.Listen ||
		next.WGPort != prev.WGPort ||
		next.WGMTU != prev.WGMTU ||
		next.WGBackend != prev.WGBackend ||
		next.ManageInput != prev.ManageInput ||
		next.ObfsKey != prev.ObfsKey ||
		next.ServerPrivateKey != prev.ServerPrivateKey
}

func cleanupWGAndNetwork(wgDev wgDevice, configDir string) {
	wgDev.Close()
	state, err := readServerNetworkLease(configDir)
	if err != nil {
		log.Print("[NAT] Журнал восстановления сохранён: ", err)
		return
	}
	if state != nil {
		if err := localServerNetwork().cleanupNetworkLease(configDir, state, true); err != nil {
			log.Print("[NAT] Журнал восстановления сохранён: ", err)
		}
	}
}

func listenWrapped(addr *net.UDPAddr) (*opportunisticUDPListener, error) {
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
