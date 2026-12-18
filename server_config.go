package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"cake-net/proto"
)

const (
	defaultConfigPath = "/etc/cake/config.json"
	defaultListenAddr = "0.0.0.0:56000"
	defaultMTU        = proto.DefaultMTU
)

// PeerConfig represents an authorized Cake client peer.
type PeerConfig struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address"`
}

// ServerConfig stores the Cake server settings.
type ServerConfig struct {
	Listen           string       `json:"listen"`
	MTU              int          `json:"mtu,omitempty"`
	ManageInput      bool         `json:"manage_input"`
	ServerPrivateKey string       `json:"server_private_key"`
	ObfsKey          string       `json:"obfs_key"`
	Peers            []PeerConfig `json:"peers"`
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("небезопасный каталог конфигурации: %s", dir)
	}
	return os.Chmod(dir, 0700)
}

func writeSyncedFileAtomically(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cake-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func lockConfigDir(dir string) (func(), error) {
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dir, ".cake.lock")
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if os.IsExist(err) {
		file, err = os.OpenFile(lockPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	}
	if err != nil {
		return nil, err
	}
	fail := func() (func(), error) {
		_ = file.Close()
		return nil, errors.New("конфигурация уже заблокирована другим процессом cake-server")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return fail()
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return fail()
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail()
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

func validateAndNormalizeServerConfig(cfg *ServerConfig) error {
	if cfg == nil {
		return errors.New("nil server config")
	}
	if strings.TrimSpace(cfg.Listen) == "" {
		cfg.Listen = defaultListenAddr
	}
	if cfg.MTU == 0 {
		cfg.MTU = defaultMTU
	}
	if cfg.MTU < proto.MinMTU || cfg.MTU > proto.MaxMTU {
		return fmt.Errorf("некорректный mtu: %d (ожидается %d..%d)", cfg.MTU, proto.MinMTU, proto.MaxMTU)
	}
	if _, err := parseListenPort(cfg.Listen); err != nil {
		return err
	}
	if _, err := proto.PublicKeyFromPrivate(cfg.ServerPrivateKey); err != nil {
		return fmt.Errorf("некорректный server_private_key: %w", err)
	}
	obfsRaw, err := proto.ParseObfsKey(cfg.ObfsKey)
	if err != nil {
		return fmt.Errorf("некорректный obfs_key: %w", err)
	}
	cfg.ObfsKey = base64.RawURLEncoding.EncodeToString(obfsRaw)
	return normalizeConfiguredPeers(cfg)
}

func normalizeConfiguredPeers(cfg *ServerConfig) error {
	seenNames := make(map[string]struct{}, len(cfg.Peers))
	seenKeys := make(map[string]struct{}, len(cfg.Peers))
	seenAddrs := make(map[string]struct{}, len(cfg.Peers))
	for i := range cfg.Peers {
		peer := &cfg.Peers[i]
		peer.Name = strings.TrimSpace(peer.Name)
		if peer.Name == "" {
			return fmt.Errorf("peers[%d]: пустое имя peer", i)
		}
		if _, dup := seenNames[peer.Name]; dup {
			return fmt.Errorf("дублирующееся имя peer %q", peer.Name)
		}
		seenNames[peer.Name] = struct{}{}

		pubRaw, err := proto.ValidateX25519Key(peer.PublicKey)
		if err != nil {
			return fmt.Errorf("peer %q: %w", peer.Name, err)
		}
		peer.PublicKey = base64.StdEncoding.EncodeToString(pubRaw)
		if _, dup := seenKeys[peer.PublicKey]; dup {
			return fmt.Errorf("дублирующийся public_key для peer %q", peer.Name)
		}
		seenKeys[peer.PublicKey] = struct{}{}

		addr, err := proto.NormalizeClientAddress(peer.Address)
		if err != nil {
			return fmt.Errorf("peer %q: %w", peer.Name, err)
		}
		peer.Address = addr
		if _, dup := seenAddrs[peer.Address]; dup {
			return fmt.Errorf("дублирующийся адрес %s для peer %q", peer.Address, peer.Name)
		}
		seenAddrs[peer.Address] = struct{}{}
	}
	return nil
}

func parseListenPort(listen string) (int, error) {
	_, portText, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return 0, fmt.Errorf("некорректный адрес listen %q: %w", listen, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("некорректный порт listen %q", listen)
	}
	return port, nil
}

func loadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ServerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("ошибка чтения %s: %w", path, err)
	}
	if err := validateAndNormalizeServerConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func saveServerConfig(path string, cfg *ServerConfig) error {
	if err := validateAndNormalizeServerConfig(cfg); err != nil {
		return err
	}
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeSyncedFileAtomically(path, data, 0600)
}

func allocateNextPeerAddress(peers []PeerConfig) (string, error) {
	used := make(map[string]struct{}, len(peers))
	for _, peer := range peers {
		if norm, err := proto.NormalizeClientAddress(peer.Address); err == nil {
			used[norm] = struct{}{}
		}
	}
	for lastOctet := 2; lastOctet <= 254; lastOctet++ {
		candidate := fmt.Sprintf("10.66.66.%d/32", lastOctet)
		if _, busy := used[candidate]; !busy {
			return candidate, nil
		}
	}
	return "", errors.New("подсеть 10.66.66.0/24 заполнена")
}
