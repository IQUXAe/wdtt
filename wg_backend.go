package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"wdtt.local/proto"
)

type wgDevice interface {
	IpcSet(string) error
	Close()
}

type kernelWGDevice struct {
	iface string
	index int
	mu    sync.Mutex
}

func (d *kernelWGDevice) Close() {
	if d == nil || d.iface == "" {
		return
	}
	if current, err := net.InterfaceByName(d.iface); err == nil && current.Index == d.index {
		_, _ = runCmd("ip", "link", "del", d.iface)
	}
}

func (d *kernelWGDevice) IpcSet(configuration string) error {
	if d == nil || d.iface == "" {
		return errors.New("kernel WireGuard is not initialized")
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	values := make(map[string]string)
	for _, line := range strings.Split(configuration, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			values[key] = value
		}
	}
	publicHex := strings.TrimSpace(values["public_key"])
	if publicHex == "" {
		return errors.New("kernel WireGuard peer update has no public key")
	}
	publicKey, err := proto.WGHexToBase64(publicHex)
	if err != nil {
		return fmt.Errorf("kernel WireGuard public key: %w", err)
	}
	args := []string{"set", d.iface, "peer", publicKey}
	if values["remove"] == "true" {
		args = append(args, "remove")
	} else if allowedIP := strings.TrimSpace(values["allowed_ip"]); allowedIP != "" {
		args = append(args, "allowed-ips", allowedIP)
	} else {
		return errors.New("kernel WireGuard peer update has no operation")
	}
	if output, err := runCmd("wg", args...); err != nil {
		return fmt.Errorf("wg peer update: %s", output)
	}
	return nil
}

func writeTempWGKeyFile(configDir, serverPrivateKey string) (string, error) {
	runtimeDir := filepath.Join(configDir, ".runtime")
	if err := os.MkdirAll(runtimeDir, 0700); err != nil {
		return "", fmt.Errorf("create WireGuard runtime directory: %w", err)
	}
	keyFile, err := os.CreateTemp(runtimeDir, "wg-private-*")
	if err != nil {
		return "", fmt.Errorf("create WireGuard key file: %w", err)
	}
	keyPath := keyFile.Name()
	if err := keyFile.Chmod(0600); err != nil {
		_ = keyFile.Close()
		_ = os.Remove(keyPath)
		return "", err
	}
	if _, err := keyFile.WriteString(serverPrivateKey + "\n"); err != nil {
		_ = keyFile.Close()
		_ = os.Remove(keyPath)
		return "", err
	}
	if err := keyFile.Close(); err != nil {
		_ = os.Remove(keyPath)
		return "", err
	}
	return keyPath, nil
}

func startKernelWG(serverPrivateKey string, wgPort, wgMTU int, configDir string) (wgDevice, error) {
	if !commandExists("wg") || !commandExists("ip") {
		return nil, errors.New("commands ip/wg are not installed")
	}
	if err := ensureServerInterfaceAvailable(); err != nil {
		return nil, err
	}
	if wgMTU < proto.MinMTU || wgMTU > proto.MaxMTU {
		wgMTU = defaultWGMTU
	}
	if output, err := runCmd("ip", "link", "add", wgIfaceName, "type", "wireguard"); err != nil {
		return nil, fmt.Errorf("kernel WireGuard unavailable: %s", output)
	}
	created, err := net.InterfaceByName(wgIfaceName)
	if err != nil {
		_, _ = runCmd("ip", "link", "del", wgIfaceName)
		return nil, err
	}
	dev := &kernelWGDevice{iface: wgIfaceName, index: created.Index}
	ok := false
	defer func() {
		if !ok {
			dev.Close()
		}
	}()

	keyPath, err := writeTempWGKeyFile(configDir, serverPrivateKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(keyPath) }()

	if output, err := runCmd("wg", "set", wgIfaceName, "private-key", keyPath, "listen-port", strconv.Itoa(wgPort)); err != nil {
		return nil, fmt.Errorf("configure kernel WireGuard: %s", output)
	}
	if err := configureInterface(wgIfaceName, wgMTU); err != nil {
		return nil, err
	}
	if err := setupFullConeNAT(wgIfaceName); err != nil {
		return nil, err
	}
	ok = true
	logWGBackend("kernel")
	return dev, nil
}

func startWGBackend(mode, serverPrivateKey string, wgPort, wgMTU int, configDir string) (wgDevice, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "kernel":
		return startKernelWG(serverPrivateKey, wgPort, wgMTU, configDir)
	case "userspace":
		dev, err := startUserspaceWG(serverPrivateKey, wgPort, wgMTU)
		if err == nil {
			logWGBackend("userspace")
		}
		return dev, err
	case "auto":
		if dev, err := startKernelWG(serverPrivateKey, wgPort, wgMTU, configDir); err == nil {
			return dev, nil
		} else {
			fmt.Printf("[WG] Kernel backend недоступен, использую userspace: %v\n", err)
		}
		dev, err := startUserspaceWG(serverPrivateKey, wgPort, wgMTU)
		if err == nil {
			logWGBackend("userspace")
		}
		return dev, err
	default:
		return nil, fmt.Errorf("unknown WireGuard backend %q", mode)
	}
}

var activeWGBackend atomicString

type atomicString struct {
	mu    sync.RWMutex
	value string
}

func (s *atomicString) Store(value string) {
	s.mu.Lock()
	s.value = value
	s.mu.Unlock()
}

func (s *atomicString) Load() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.value
}

func logWGBackend(name string) {
	activeWGBackend.Store(name)
	fmt.Printf("[WG] Backend: %s\n", name)
}
