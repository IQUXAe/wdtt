package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type warpMasqueConfig struct {
	Version        int    `json:"version"`
	PrivateKey     string `json:"private_key"`
	EndpointV4     string `json:"endpoint_v4"`
	EndpointH2V4   string `json:"endpoint_h2_v4"`
	EndpointPubKey string `json:"endpoint_pub_key"`
	DeviceID       string `json:"device_id"`
	AccessToken    string `json:"access_token"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
}

func inRange(value, minimum, maximum int) bool {
	return value >= minimum && value <= maximum
}

func (cfg *warpMasqueConfig) validate() error {
	if cfg == nil {
		return errors.New("пустая конфигурация WARP")
	}
	if cfg.Version != warpConfigVersion {
		return fmt.Errorf("неподдерживаемая версия конфигурации WARP: %d", cfg.Version)
	}
	if _, err := cfg.privateKey(); err != nil {
		return err
	}
	if _, err := cfg.endpointPublicKey(); err != nil {
		return err
	}
	if net.ParseIP(cfg.EndpointV4) == nil {
		return fmt.Errorf("некорректный WARP HTTP/3 endpoint: %q", cfg.EndpointV4)
	}
	if cfg.EndpointH2V4 == "" {
		cfg.EndpointH2V4 = warpDefaultH2Endpoint
	}
	if net.ParseIP(cfg.EndpointH2V4) == nil {
		return fmt.Errorf("некорректный WARP HTTP/2 endpoint: %q", cfg.EndpointH2V4)
	}
	if ip, err := netip.ParseAddr(cfg.IPv4); err != nil || !ip.Is4() {
		return fmt.Errorf("некорректный внутренний IPv4 WARP: %q", cfg.IPv4)
	}
	return nil
}

func (cfg *warpMasqueConfig) privateKey() (*ecdsa.PrivateKey, error) {
	encoded, err := base64.StdEncoding.DecodeString(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("декодирование приватного ключа WARP: %w", err)
	}
	key, err := x509.ParseECPrivateKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("разбор приватного ключа WARP: %w", err)
	}
	return key, nil
}

func (cfg *warpMasqueConfig) endpointPublicKey() (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(cfg.EndpointPubKey))
	if block == nil {
		return nil, errors.New("декодирование закреплённого ключа WARP endpoint")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("разбор закреплённого ключа WARP endpoint: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("закреплённый ключ WARP endpoint не является ECDSA")
	}
	return key, nil
}

func loadWarpMasqueConfig(path string) (*warpMasqueConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg warpMasqueConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("разбор конфигурации WARP: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func saveWarpMasqueConfig(path string, cfg *warpMasqueConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("создание каталога конфигурации WARP: %w", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("кодирование конфигурации WARP: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".rt-masque-*.tmp")
	if err != nil {
		return fmt.Errorf("создание временной конфигурации WARP: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("запись конфигурации WARP: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("синхронизация конфигурации WARP: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("закрытие конфигурации WARP: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("сохранение конфигурации WARP: %w", err)
	}
	committed = true
	return nil
}

func randomBytes(size int) ([]byte, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return nil, err
	}
	return value, nil
}

func endpointHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		host = strings.Trim(host, "[]")
		if net.ParseIP(host) == nil {
			return "", fmt.Errorf("некорректный endpoint %q", raw)
		}
		return host, nil
	}
	host := strings.Trim(raw, "[]")
	if net.ParseIP(host) == nil {
		return "", fmt.Errorf("некорректный endpoint %q", raw)
	}
	return host, nil
}
