package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wdtt.local/proto"
)

const startupConfigPrefix = "START_CONFIG|"

var clientVersion = "22"
var sourceRevision = "development"

func printRuntimeInfo() bool {
	if len(os.Args) != 2 || os.Args[1] != "-runtime-info" {
		return false
	}
	fmt.Printf("WDTT_RUNTIME_V1|%s|%s|startup=1|proxy=1\n", clientVersion, sourceRevision)
	return true
}

func outputWireGuardConfig(finalConf string) {
	fmt.Println()
	fmt.Println("╔══════════════ WireGuard Конфиг ══════════════╗")
	for _, line := range strings.Split(finalConf, "\n") {
		fmt.Printf("║ %-44s ║\n", line)
	}
	fmt.Println("╚══════════════════════════════════════════════╝")
	if err := os.WriteFile("wg-turn.conf", []byte(finalConf+"\n"), 0600); err != nil {
		log.Printf("[КОНФИГ] Ошибка сохранения: %v", err)
	} else {
		log.Println("[КОНФИГ] Сохранён в wg-turn.conf")
	}
}

type nativeStartupSecrets struct {
	Link              string `json:"link,omitempty"`
	ObfsKey           string `json:"obfs_key,omitempty"`
	ServerPublicKey   string `json:"server_public_key,omitempty"`
	ClientPrivateKey  string `json:"client_private_key,omitempty"`
	ClientAddress     string `json:"client_address,omitempty"`
	DNS               string `json:"dns,omitempty"`
	MTU               int    `json:"mtu,omitempty"`
	SocksUsername     string `json:"socks_username,omitempty"`
	SocksPassword     string `json:"socks_password,omitempty"`
	TeamsStore        string `json:"teams_store,omitempty"`
	TeamsKey          string `json:"teams_key,omitempty"`
	TeamsRetryPending bool   `json:"teams_retry_pending,omitempty"`
}

func resolveClientProfile(
	linkFlag, peerFlag, obfsKeyFlag, serverPubFlag, clientPrivFlag, clientAddrFlag, dnsFlag string,
	mtuFlag int,
	secrets nativeStartupSecrets,
) (proto.ClientProfile, error) {
	var profile proto.ClientProfile
	rawLink := strings.TrimSpace(secrets.Link)
	if rawLink == "" {
		rawLink = strings.TrimSpace(linkFlag)
	}
	if rawLink != "" {
		parsed, err := proto.ParseLink(rawLink)
		if err != nil {
			return proto.ClientProfile{}, err
		}
		profile = parsed
	}

	if cleanPeer := strings.TrimSpace(peerFlag); cleanPeer != "" {
		host, portText, err := net.SplitHostPort(cleanPeer)
		if err != nil {
			return proto.ClientProfile{}, fmt.Errorf("некорректный -peer %q: %w", cleanPeer, err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return proto.ClientProfile{}, fmt.Errorf("некорректный порт в -peer %q", cleanPeer)
		}
		profile.Host = host
		profile.Port = port
	}

	overrideString := func(dst *string, secretVal, flagVal string) {
		if s := strings.TrimSpace(secretVal); s != "" {
			*dst = s
		} else if f := strings.TrimSpace(flagVal); f != "" {
			*dst = f
		}
	}
	overrideString(&profile.ObfsKey, secrets.ObfsKey, obfsKeyFlag)
	overrideString(&profile.ServerPublicKey, secrets.ServerPublicKey, serverPubFlag)
	overrideString(&profile.ClientPrivateKey, secrets.ClientPrivateKey, clientPrivFlag)
	overrideString(&profile.Address, secrets.ClientAddress, clientAddrFlag)
	overrideString(&profile.DNS, secrets.DNS, dnsFlag)
	if secrets.MTU > 0 {
		profile.MTU = secrets.MTU
	} else if mtuFlag > 0 {
		profile.MTU = mtuFlag
	}

	return profile.Normalized()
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

type transportLifecycle struct {
	mu               sync.Mutex
	sleeping         bool
	sleepTimer       *time.Timer
	sleepGeneration  uint64
	activeDispatcher atomic.Pointer[Dispatcher]
	controller       atomic.Pointer[connectionPolicy]
	pauseFlag        int32
}

func newTransportLifecycle() *transportLifecycle {
	lc := &transportLifecycle{}
	lc.controller.Store(newConnectionPolicy("", false))
	return lc
}

func (lc *transportLifecycle) cancelSleepTimerLocked() {
	lc.sleepGeneration++
	if lc.sleepTimer != nil {
		lc.sleepTimer.Stop()
		lc.sleepTimer = nil
	}
}

func (lc *transportLifecycle) startStdinControlLoop(cancel context.CancelFunc, startupConfigCh chan<- nativeStartupConfigResult) {
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 4096), 48*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			deviceSleepCommand := line == "DEVICE_SLEEP" || line == "DEVICE_SLEEP_HOLD" ||
				line == "DEVICE_SLEEP_STARTUP" || line == "DEVICE_WAKE"
			if controller := lc.controller.Load(); controller != nil && !deviceSleepCommand {
				controller.command(line)
			}
			switch {
			case line == "CONNECTION_NETWORK" || line == "CONNECTION_OFFLINE":
			case line == "CONNECTION_ONLINE" || line == "CONNECTION_RECOVERED":
				lc.mu.Lock()
				if dispatcher := lc.activeDispatcher.Load(); dispatcher != nil && !lc.sleeping {
					dispatcher.noteDeviceWake(time.Now())
				}
				lc.mu.Unlock()
			case strings.HasPrefix(line, startupConfigPrefix):
				secrets, err := decodeNativeStartupSecrets(strings.TrimPrefix(line, startupConfigPrefix))
				select {
				case startupConfigCh <- nativeStartupConfigResult{secrets: secrets, err: err}:
				default:
					log.Printf("[STDIN] Повторная конфигурация запуска проигнорирована")
				}
			case line == "PAUSE":
				log.Printf("[STDIN] Команда PAUSE")
				atomic.StoreInt32(&lc.pauseFlag, 1)
			case line == "RESUME":
				log.Printf("[STDIN] Команда RESUME")
				atomic.StoreInt32(&lc.pauseFlag, 0)
			case line == "DEVICE_SLEEP":
				lc.handleSleep()
			case line == "DEVICE_SLEEP_HOLD" || line == "DEVICE_SLEEP_STARTUP":
				lc.handleSleepHoldOrStartup(line)
			case line == "DEVICE_WAKE":
				lc.handleWake()
			case line == "STOP":
				log.Printf("[STDIN] Команда STOP")
				cancel()
				return
			default:
				log.Printf("[STDIN] Неизвестная команда проигнорирована")
			}
		}
	}()
}

func (lc *transportLifecycle) handleSleep() {
	lc.mu.Lock()
	lc.cancelSleepTimerLocked()
	lc.controller.Load().command("DEVICE_SLEEP")
	lc.sleeping = true
	if dispatcher := lc.activeDispatcher.Load(); dispatcher != nil {
		dispatcher.noteDeviceSleep()
	}
	lc.mu.Unlock()
	log.Printf("[STDIN] Экран выключен, контроль сетевых тайм-аутов приостановлен")
}

func (lc *transportLifecycle) handleSleepHoldOrStartup(line string) {
	lc.mu.Lock()
	lc.cancelSleepTimerLocked()
	lc.controller.Load().command(line)
	wasSleeping := lc.sleeping
	lc.sleeping = false
	if dispatcher := lc.activeDispatcher.Load(); dispatcher != nil && wasSleeping {
		dispatcher.noteDeviceWake(time.Now())
	}
	if line == "DEVICE_SLEEP_STARTUP" {
		generation := lc.sleepGeneration
		lc.sleepTimer = time.AfterFunc(connectionScreenOffStartupWindow, func() {
			lc.mu.Lock()
			defer lc.mu.Unlock()
			if generation != lc.sleepGeneration {
				return
			}
			lc.sleepTimer = nil
			lc.sleeping = true
			lc.controller.Load().command("DEVICE_SLEEP")
			if dispatcher := lc.activeDispatcher.Load(); dispatcher != nil {
				dispatcher.noteDeviceSleep()
			}
			log.Print("[STDIN] Окно запуска во сне завершено; обычная политика сна восстановлена")
		})
	}
	lc.mu.Unlock()
	if line == "DEVICE_SLEEP_STARTUP" {
		log.Print("[STDIN] Экран выключен; короткое окно запуска транспорта без постоянного удержания")
	} else {
		log.Print("[STDIN] Экран выключен; удержание и восстановление каналов продолжаются")
	}
}

func (lc *transportLifecycle) handleWake() {
	lc.mu.Lock()
	lc.cancelSleepTimerLocked()
	lc.controller.Load().command("DEVICE_WAKE")
	lc.sleeping = false
	if dispatcher := lc.activeDispatcher.Load(); dispatcher != nil {
		dispatcher.noteDeviceWake(time.Now())
	}
	lc.mu.Unlock()
	log.Printf("[STDIN] Экран включён, отправлена немедленная проверка каналов")
}
