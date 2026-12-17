package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"wdtt.local/proto"
)

func runServerSubcommand(cmd string, args []string, out io.Writer) error {
	switch cmd {
	case "init":
		return runInitCommand(args, out)
	case "add-peer":
		return runAddPeerCommand(args, out)
	case "del-peer":
		return runDelPeerCommand(args, out)
	case "list-peers":
		return runListPeersCommand(args, out)
	default:
		return fmt.Errorf("неизвестная команда %q", cmd)
	}
}

func appendPeerAndFormatLink(
	cfg *ServerConfig,
	name, host string,
	port int,
	dns string,
	mtu int,
) (PeerConfig, string, error) {
	addr, err := allocateNextPeerAddress(cfg.Peers)
	if err != nil {
		return PeerConfig{}, "", err
	}
	cPriv, cPub, err := generateKeyPair()
	if err != nil {
		return PeerConfig{}, "", err
	}
	sPub, err := publicKeyFromPrivate(cfg.ServerPrivateKey)
	if err != nil {
		return PeerConfig{}, "", err
	}
	peer := PeerConfig{Name: name, PublicKey: cPub, Address: addr}
	cfg.Peers = append(cfg.Peers, peer)

	if strings.TrimSpace(host) == "" {
		return peer, "", nil
	}
	if port == 0 {
		port, err = parseListenPort(cfg.Listen)
		if err != nil {
			return PeerConfig{}, "", err
		}
	}
	link, err := proto.FormatLink(proto.ClientProfile{
		Host:             strings.TrimSpace(host),
		Port:             port,
		ObfsKey:          cfg.ObfsKey,
		ServerPublicKey:  sPub,
		ClientPrivateKey: cPriv,
		Address:          addr,
		DNS:              dns,
		MTU:              mtu,
		Name:             name,
	})
	return peer, link, err
}

func runInitCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", defaultConfigPath, "путь к config.json")
	listen := fs.String("listen", defaultListenAddr, "UDP адрес прослушивания")
	wgPort := fs.Int("wg-port", defaultInternalWGPort, "внутренний порт WireGuard")
	wgMTU := fs.Int("wg-mtu", defaultWGMTU, "MTU интерфейса WireGuard")
	wgBackend := fs.String("wg-backend", defaultWGBackend, "WireGuard backend: auto|kernel|userspace")
	manageInput := fs.Bool("manage-input", false, "управлять входным firewall UDP")
	host := fs.String("host", "", "публичный IP или домен для ссылки")
	peerName := fs.String("peer", "default", "имя первого пира")
	dns := fs.String("dns", proto.DefaultDNS, "DNS для ссылки клиента")
	mtu := fs.Int("mtu", defaultWGMTU, "MTU для ссылки клиента")
	force := fs.Bool("force", false, "перезаписать существующий config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*force {
		if _, err := os.Stat(*configPath); err == nil {
			return fmt.Errorf("конфиг уже существует: %s (используйте -force для перезаписи)", *configPath)
		}
	}
	unlock, err := lockConfigDir(filepath.Dir(*configPath))
	if err != nil {
		return err
	}
	defer unlock()

	cfg, sPub, initialLink, err := buildInitialConfig(*listen, *wgPort, *wgMTU, *wgBackend, *manageInput, *host, *peerName, *dns, *mtu)
	if err != nil {
		return err
	}
	if err := saveServerConfig(*configPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "Config saved: %s\nServer PublicKey: %s\n", *configPath, sPub)
	if initialLink != "" {
		fmt.Fprintf(out, "Link (%s):\n%s\n", strings.TrimSpace(*peerName), initialLink)
	}
	return nil
}

func buildInitialConfig(
	listen string,
	wgPort, wgMTU int,
	wgBackend string,
	manageInput bool,
	host, peerName, dns string,
	mtu int,
) (*ServerConfig, string, string, error) {
	sPriv, sPub, err := generateKeyPair()
	if err != nil {
		return nil, "", "", err
	}
	obfsKey, err := proto.GenerateObfsKey()
	if err != nil {
		return nil, "", "", err
	}
	cfg := &ServerConfig{
		Listen:           listen,
		WGPort:           wgPort,
		WGMTU:            wgMTU,
		WGBackend:        wgBackend,
		ManageInput:      manageInput,
		ServerPrivateKey: sPriv,
		ObfsKey:          obfsKey,
	}
	cleanPeer := strings.TrimSpace(peerName)
	if cleanPeer == "" {
		return cfg, sPub, "", nil
	}
	_, link, err := appendPeerAndFormatLink(cfg, cleanPeer, host, 0, dns, mtu)
	return cfg, sPub, link, err
}

func runAddPeerCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("add-peer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", defaultConfigPath, "путь к config.json")
	name := fs.String("name", "", "имя пира")
	host := fs.String("host", "", "публичный IP или домен сервера")
	port := fs.Int("port", 0, "публичный порт для ссылки (по умолчанию из listen)")
	dns := fs.String("dns", proto.DefaultDNS, "DNS для ссылки")
	mtu := fs.Int("mtu", defaultWGMTU, "MTU для ссылки")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cleanName := strings.TrimSpace(*name)
	cleanHost := strings.TrimSpace(*host)
	if cleanName == "" || cleanHost == "" {
		return fmt.Errorf("нужно указать -name и -host")
	}
	unlock, err := lockConfigDir(filepath.Dir(*configPath))
	if err != nil {
		return err
	}
	defer unlock()

	cfg, err := loadServerConfig(*configPath)
	if err != nil {
		return err
	}
	peer, link, err := appendPeerAndFormatLink(cfg, cleanName, cleanHost, *port, *dns, *mtu)
	if err != nil {
		return err
	}
	if err := saveServerConfig(*configPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "Peer added: %s (%s)\n%s\n", peer.Name, peer.Address, link)
	return nil
}

func runDelPeerCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("del-peer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", defaultConfigPath, "путь к config.json")
	name := fs.String("name", "", "имя пира")
	pubKey := fs.String("pubkey", "", "публичный ключ пира")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cleanName := strings.TrimSpace(*name)
	cleanKey := strings.TrimSpace(*pubKey)
	if cleanName == "" && cleanKey == "" {
		return fmt.Errorf("нужно указать -name или -pubkey")
	}
	unlock, err := lockConfigDir(filepath.Dir(*configPath))
	if err != nil {
		return err
	}
	defer unlock()

	cfg, err := loadServerConfig(*configPath)
	if err != nil {
		return err
	}
	filtered := make([]PeerConfig, 0, len(cfg.Peers))
	removed := 0
	for _, peer := range cfg.Peers {
		if (cleanName != "" && peer.Name == cleanName) || (cleanKey != "" && peer.PublicKey == cleanKey) {
			removed++
			continue
		}
		filtered = append(filtered, peer)
	}
	if removed == 0 {
		return fmt.Errorf("пир не найден")
	}
	cfg.Peers = filtered
	if err := saveServerConfig(*configPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "Removed %d peer(s)\n", removed)
	return nil
}

func runListPeersCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("list-peers", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", defaultConfigPath, "путь к config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadServerConfig(*configPath)
	if err != nil {
		return err
	}
	if len(cfg.Peers) == 0 {
		fmt.Fprintln(out, "(no peers)")
		return nil
	}
	for _, peer := range cfg.Peers {
		fmt.Fprintf(out, "%s\t%s\t%s\n", peer.Name, peer.Address, peer.PublicKey)
	}
	return nil
}
