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

	"cake-net/proto"
)

const (
	cakeServerVersion = "1"
	cakeIfaceName     = "cake0"
	cakeServerAddr    = "10.66.66.1"
	cakeServerCIDR    = cakeServerAddr + "/24"
	clientIdleTimeout = 90 * time.Second
)

func handleServerCLISubcommand() bool {
	if len(os.Args) <= 1 {
		return false
	}
	switch os.Args[1] {
	case "--version", "-version":
		fmt.Println(cakeServerVersion)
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
	networkCleanupFlag := flag.Bool("network-cleanup", false, "восстановить только подтверждённые сетевые изменения остановленного Cake")
	flag.Parse()
	proto.MetricsEnabled.Store(os.Getenv("CAKE_TRANSPORT_METRICS") == "1")

	configDir := filepath.Dir(*configPath)
	if *networkCleanupFlag {
		if err := runNetworkCleanup(configDir); err != nil {
			log.Print("[NAT] Восстановление остановлено: ", err)
			os.Exit(1)
		}
		fmt.Println("CAKE_NETWORK_CLEANUP=ok")
		return
	}

	cfg, serverPriv, obfsKey := mustLoadServerStartup(*configPath)
	defer proto.ZeroBytes(serverPriv)
	defer proto.ZeroBytes(obfsKey)

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	log.Println("══════════════════════════════════════════")
	log.Printf("   Cake Server (%s)", proto.CakeVersion)
	log.Printf("   HW AES: %v (%s)", proto.HardwareAESAvailable(), proto.CipherName(proto.NegotiateCipher(proto.PreferredCipherCaps(), proto.PreferredCipherCaps())))
	log.Println("══════════════════════════════════════════")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	setupSignalHandlers(cancel, done, configDir)

	runServer(ctx, *configPath, configDir, cfg, serverPriv, obfsKey)
}

func mustLoadServerStartup(configPath string) (*ServerConfig, []byte, []byte) {
	cfg, err := loadServerConfig(configPath)
	if err != nil {
		log.Fatalf("[CONFIG] Не удалось загрузить %s: %v", configPath, err)
	}
	serverPriv, err := proto.ValidateX25519Key(cfg.ServerPrivateKey)
	if err != nil {
		log.Fatalf("[CONFIG] Некорректный server_private_key: %v", err)
	}
	obfsKey, err := proto.ParseObfsKey(cfg.ObfsKey)
	if err != nil {
		log.Fatalf("[CONFIG] Некорректный obfs_key: %v", err)
	}
	serverNetworkConfigDir = filepath.Dir(configPath)
	if cfg.ManageInput {
		listenPort, err := parseListenPort(cfg.Listen)
		if err != nil {
			log.Fatal("[NAT] Некорректный порт listen firewall")
		}
		serverNetworkInputPorts = [2]int{listenPort, 0}
	}
	return cfg, serverPriv, obfsKey
}

func runServer(ctx context.Context, configPath, configDir string, cfg *ServerConfig, serverPriv, obfsKey []byte) {
	unlockConfig, err := lockConfigDir(configDir)
	if err != nil {
		log.Fatalf("[CONFIG] Безопасный запуск остановлен: %v", err)
	}
	defer unlockConfig()

	if err := cleanupServerNetwork(configDir); err != nil {
		log.Fatalf("[NAT] Прежняя сеть требует безопасного восстановления: %v", err)
	}

	tunDev, err := openCakeTUN(cfg.MTU, configDir)
	if err != nil {
		log.Fatalf("[TUN] Запуск: %v", err)
	}
	defer cleanupTUNAndNetwork(tunDev, configDir)

	peers := newPeerRegistry(cfg)
	startReloadHandler(ctx, configPath, cfg, peers)
	go readTUNLoop(ctx, tunDev)
	go statsLoop(ctx)

	addr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		log.Fatalf("[UDP] %v", err)
	}
	listener, err := listenWrapped(addr)
	if err != nil {
		log.Fatalf("[CAKE] %v", err)
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })

	log.Printf("   UDP: %s | TUN: %s (MTU=%d) | NAT: %s | Peers: %d", cfg.Listen, cakeIfaceName, cfg.MTU, natType, len(cfg.Peers))
	log.Println("[SERVER] Готов")
	acceptClientLoop(ctx, listener, tunDev, peers, serverPriv, obfsKey)
}

func acceptClientLoop(
	ctx context.Context,
	listener *opportunisticUDPListener,
	tun tunDevice,
	peers *peerRegistry,
	serverPriv, obfsKey []byte,
) {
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
			handleConn(ctx, conn, remote, tun, peers, serverPriv, obfsKey)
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

func startReloadHandler(ctx context.Context, configPath string, initialCfg *ServerConfig, peers *peerRegistry) {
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
			if reloaded.Listen != prevCfg.Listen ||
				reloaded.MTU != prevCfg.MTU ||
				reloaded.ManageInput != prevCfg.ManageInput ||
				reloaded.ObfsKey != prevCfg.ObfsKey ||
				reloaded.ServerPrivateKey != prevCfg.ServerPrivateKey {
				log.Print("[RELOAD] Изменения listen/mtu/manage_input/ключей требуют перезапуска сервиса")
			}
			prevCfg = *reloaded
			allowed := peers.update(reloaded.Peers)
			revokeMissingPeers(allowed)
		}
	}()
}

func cleanupTUNAndNetwork(tunDev tunDevice, configDir string) {
	if tunDev != nil {
		_ = tunDev.Close()
	}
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
		return nil, fmt.Errorf("cake: udp listen: %w", err)
	}
	log.Printf(
		"[UDP] ReadBatch=%d | WriteBatch=opportunistic/%d | queue=%d",
		listenConfig.ReadBatchSize,
		listenConfig.WriteBatchSize,
		listenConfig.WriteQueueSize,
	)
	return listener, nil
}
