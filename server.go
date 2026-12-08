package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"wdtt.local/proto"

	"golang.org/x/crypto/curve25519"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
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

// A WireGuard peer has one roaming UDP endpoint. Previously every DTLS worker
// opened its own localhost UDP socket, so packets from one phone continuously
// replaced that endpoint and replies were sent through an arbitrary worker.
// A deviceWGRelay gives all workers of one device one stable source socket and
// only multiplexes the already-encrypted WireGuard datagrams around it.
type deviceWGAttachment struct {
	lease      atomic.Pointer[accessWorkerLease]
	queue      *transportQueue
	downstream chan []byte
}

type deviceWGRelay struct {
	lastOrderReport time.Time
	uplinkOrder     transportOrder
	key             string
	conn            *net.UDPConn
	mu              sync.Mutex
	attachments     map[*deviceWGAttachment]struct{}
	order           []*deviceWGAttachment
	rrIndex         int
	rrCount         int
	closed          bool
}

var deviceWGRelays = struct {
	sync.Mutex
	byKey map[string]*deviceWGRelay
}{byKey: make(map[string]*deviceWGRelay)}

func acquireDeviceWGRelay(deviceID, wgEndpoint string) (*deviceWGRelay, *deviceWGAttachment, error) {
	key := deviceID + "\x00" + wgEndpoint
	deviceWGRelays.Lock()
	defer deviceWGRelays.Unlock()

	relay := deviceWGRelays.byKey[key]
	if relay == nil {
		remote, err := net.ResolveUDPAddr("udp", wgEndpoint)
		if err != nil {
			return nil, nil, err
		}
		conn, err := net.DialUDP("udp", nil, remote)
		if err != nil {
			return nil, nil, err
		}
		_ = conn.SetReadBuffer(2 * 1024 * 1024)
		_ = conn.SetWriteBuffer(2 * 1024 * 1024)
		relay = &deviceWGRelay{
			key:         key,
			conn:        conn,
			attachments: make(map[*deviceWGAttachment]struct{}),
		}
		deviceWGRelays.byKey[key] = relay
		go relay.readLoop()
	}
	attachment := &deviceWGAttachment{downstream: make(chan []byte, 384)}
	if transportMetricsEnabled {
		attachment.queue = newTransportQueue(384)
	}
	// The registry lock protects lookup/lifetime, not the readers of this
	// relay. Publication must use the same lock as dispatch and release.
	relay.mu.Lock()
	relay.attachments[attachment] = struct{}{}
	relay.order = append(relay.order, attachment)
	relay.mu.Unlock()
	return relay, attachment, nil
}

func (relay *deviceWGRelay) release(attachment *deviceWGAttachment) {
	if relay == nil || attachment == nil {
		return
	}
	deviceWGRelays.Lock()
	defer deviceWGRelays.Unlock()
	relay.mu.Lock()
	delete(relay.attachments, attachment)
	attachment.drainMeasured()
	for i, candidate := range relay.order {
		if candidate == attachment {
			relay.order = append(relay.order[:i], relay.order[i+1:]...)
			break
		}
	}
	if len(relay.order) == 0 {
		relay.rrIndex = 0
		relay.rrCount = 0
	} else {
		relay.rrIndex %= len(relay.order)
	}
	empty := len(relay.attachments) == 0
	if empty && !relay.closed {
		relay.uplinkOrder.report("server_uplink")
		relay.closed = true
		_ = relay.conn.Close()
	}
	relay.mu.Unlock()
	if empty && deviceWGRelays.byKey[relay.key] == relay {
		delete(deviceWGRelays.byKey, relay.key)
	}
}

func (relay *deviceWGRelay) writeFrom(attachment *deviceWGAttachment, packet []byte) error {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.closed {
		return net.ErrClosed
	}
	if _, ok := relay.attachments[attachment]; !ok || attachment.isRetired() {
		return net.ErrClosed
	}
	relay.uplinkOrder.observe(packet)
	if transportMetricsEnabled && time.Since(relay.lastOrderReport) >= 5*time.Second {
		relay.uplinkOrder.report("server_uplink")
		relay.lastOrderReport = time.Now()
	}
	_, err := relay.conn.Write(packet)
	return err
}

func (relay *deviceWGRelay) nextAttachment() *deviceWGAttachment {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	return relay.nextAttachmentLocked()
}

func (relay *deviceWGRelay) nextAttachmentLocked() *deviceWGAttachment {
	if relay.closed || len(relay.order) == 0 {
		return nil
	}
	for attempts := 0; attempts < len(relay.order); attempts++ {
		index := relay.rrIndex % len(relay.order)
		attachment := relay.order[index]
		if _, attached := relay.attachments[attachment]; attached && !attachment.isRetired() {
			relay.rrCount++
			if relay.rrCount >= multipathRelayChunk {
				relay.rrIndex = (index + 1) % len(relay.order)
				relay.rrCount = 0
			}
			return attachment
		}
		relay.rrIndex = (index + 1) % len(relay.order)
		relay.rrCount = 0
	}
	return nil
}

func (relay *deviceWGRelay) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, err := relay.conn.Read(buf)
		if err != nil {
			return
		}
		relay.dispatchPacket(buf[:n])
	}
}

func deviceLogRef(deviceID string) string {
	clean := strings.TrimSpace(deviceID)
	if clean == "" {
		return "unknown"
	}
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:6])
}

// ==================== База данных ====================

type ClientDevice struct {
	ExtraFields    map[string]json.RawMessage `json:"-"` // Preserve compatible fields written by another server/client version.
	DeviceID       string                     `json:"device_id"`
	IP             string                     `json:"ip"`
	PrivKey        string                     `json:"priv_key"`
	PubKey         string                     `json:"pub_key"`
	Name           string                     `json:"name,omitempty"`
	Manufacturer   string                     `json:"manufacturer,omitempty"`
	Brand          string                     `json:"brand,omitempty"`
	Model          string                     `json:"model,omitempty"`
	AndroidVersion string                     `json:"android_version,omitempty"`
	SDK            int                        `json:"sdk,omitempty"`
	ABI            string                     `json:"abi,omitempty"`
	AppVersion     string                     `json:"app_version,omitempty"`
	Locale         string                     `json:"locale,omitempty"`
	Country        string                     `json:"country,omitempty"`
	TimeZone       string                     `json:"time_zone,omitempty"`
	RemoteIP       string                     `json:"remote_ip,omitempty"`
	LastSeenAt     int64                      `json:"last_seen_at,omitempty"`
}

type PasswordEntry struct {
	ExtraFields    map[string]json.RawMessage `json:"-"`                     // Preserve compatible fields written by another server/client version.
	DeviceID       string                     `json:"device_id"`             // пусто = ещё не привязан
	ExpiresAt      int64                      `json:"expires_at"`            // unix timestamp
	PurgeAfter     int64                      `json:"purge_after,omitempty"` // 0 = retain until explicit deletion
	DownBytes      int64                      `json:"down_bytes"`            // скачано клиентом
	UpBytes        int64                      `json:"up_bytes"`              // отдано клиентом
	Traffic        []TrafficBucket            `json:"traffic,omitempty"`
	TrafficImports map[string]TrafficImport   `json:"traffic_imports,omitempty"`
	Label          string                     `json:"label,omitempty"`
	VkHash         string                     `json:"vk_hash,omitempty"`
	Ports          string                     `json:"ports,omitempty"` // "dtls,wg,tun"
	IsDeactivated  bool                       `json:"is_deactivated,omitempty"`
	BindHistory    []BindHistoryEntry         `json:"bind_history,omitempty"`
}

type TrafficImport struct {
	DownloadQuotaBytes int64                      `json:"download_quota_bytes,omitempty"`
	UploadQuotaBytes   int64                      `json:"upload_quota_bytes,omitempty"`
	QuotaBytes         int64                      `json:"quota_bytes,omitempty"`
	ExtraFields        map[string]json.RawMessage `json:"-"` // Preserve compatible fields written by another server/client version.
	DownBytes          int64                      `json:"down_bytes"`
	UpBytes            int64                      `json:"up_bytes"`
	AppliedAt          int64                      `json:"applied_at"`
}

type AdminProfileEntry struct {
	ExtraFields     map[string]json.RawMessage `json:"-"` // Preserve compatible fields written by another server/client version.
	VkHashes        string                     `json:"vk_hashes,omitempty"`
	SecondaryVkHash string                     `json:"secondary_vk_hash,omitempty"`
	ProfileName     string                     `json:"profile_name,omitempty"`
	WorkersPerHash  int                        `json:"workers_per_hash,omitempty"`
	Protocol        string                     `json:"protocol,omitempty"`
	ListenPort      int                        `json:"listen_port,omitempty"`
	SNI             string                     `json:"sni,omitempty"`
	NoDNS           bool                       `json:"no_dns,omitempty"`
	VpnDNSSelection string                     `json:"vpn_dns_selection,omitempty"`
	VpnDNSCustom    string                     `json:"vpn_dns_custom,omitempty"`
	Ports           string                     `json:"ports,omitempty"`      // "dtls,wg,tun"
	DeviceIDs       []string                   `json:"device_ids,omitempty"` // устройства, подключавшиеся по main_password
	UpdatedAt       int64                      `json:"updated_at,omitempty"`
}

type TrafficBucket struct {
	ExtraFields map[string]json.RawMessage `json:"-"` // Preserve compatible fields written by another server/client version.
	Date        string                     `json:"date"`
	DownBytes   int64                      `json:"down_bytes"`
	UpBytes     int64                      `json:"up_bytes"`
}

type BindHistoryEntry struct {
	ExtraFields map[string]json.RawMessage `json:"-"` // Preserve compatible fields written by another server/client version.
	DeviceID    string                     `json:"device_id"`
	DeviceName  string                     `json:"device_name,omitempty"`
	DeviceIP    string                     `json:"device_ip,omitempty"`
	RemoteIP    string                     `json:"remote_ip,omitempty"`
	Country     string                     `json:"country,omitempty"`
	BoundAt     int64                      `json:"bound_at,omitempty"`
	UnboundAt   int64                      `json:"unbound_at,omitempty"`
	EventAt     int64                      `json:"event_at,omitempty"`
	Status      string                     `json:"status"`
	Note        string                     `json:"note,omitempty"`
}

type Database struct {
	ExtraFields    map[string]json.RawMessage `json:"-"` // Preserve compatible fields written by another server/client version.
	MainPassword   string                     `json:"main_password"`
	DNS            string                     `json:"dns,omitempty"`
	MaxPasswords   int                        `json:"max_passwords,omitempty"`
	DefaultPorts   string                     `json:"default_ports,omitempty"`
	PublicIP       string                     `json:"public_ip,omitempty"`
	AdminProfile   AdminProfileEntry          `json:"admin_profile,omitempty"`
	AdminDownBytes int64                      `json:"admin_down_bytes,omitempty"`
	AdminUpBytes   int64                      `json:"admin_up_bytes,omitempty"`
	AdminTraffic   []TrafficBucket            `json:"admin_traffic,omitempty"`
	Passwords      map[string]*PasswordEntry  `json:"passwords"`
	Devices        map[string]*ClientDevice   `json:"devices"`
}

type deviceInfoPayload struct {
	Name           string `json:"name"`
	Manufacturer   string `json:"manufacturer"`
	Brand          string `json:"brand"`
	Model          string `json:"model"`
	AndroidVersion string `json:"android_version"`
	SDK            int    `json:"sdk"`
	ABI            string `json:"abi"`
	AppVersion     string `json:"app_version"`
	Locale         string `json:"locale"`
	Country        string `json:"country"`
	TimeZone       string `json:"time_zone"`
}

var (
	db      *Database
	dbMutex sync.Mutex
	dbFile  string
)

var dbTrafficDirty int32

var serverDNS atomic.Value
var serverDefaultPorts atomic.Value
var serverPublicIPOverride atomic.Value

func setServerDNS(value string) {
	if strings.TrimSpace(value) == "" {
		value = defaultDNS
	}
	serverDNS.Store(value)
}

func getServerDNS() string {
	value, _ := serverDNS.Load().(string)
	if strings.TrimSpace(value) == "" {
		return defaultDNS
	}
	return value
}

func setServerDefaultPorts(value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		value = "56000,56001,9000"
	}
	serverDefaultPorts.Store(value)
}

func getServerDefaultPorts() string {
	value, _ := serverDefaultPorts.Load().(string)
	if strings.TrimSpace(value) == "" {
		return "56000,56001,9000"
	}
	return value
}

func setServerPublicIPOverride(value string) {
	serverPublicIPOverride.Store(strings.TrimSpace(value))
}

func getServerPublicIPOverride() string {
	value, _ := serverPublicIPOverride.Load().(string)
	return strings.TrimSpace(value)
}

var serverWrapKeys = newWrapKeyStore()

const (
	passChars                    = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
	generatedPasswordLen         = 16
	defaultMaxGeneratedPasswords = 50
)

var maxGeneratedPasswords = defaultMaxGeneratedPasswords

func generatePassword() string {
	b := make([]byte, generatedPasswordLen)
	randomBytes := make([]byte, len(b))
	if _, err := rand.Read(randomBytes); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = passChars[int(now+int64(i))%len(passChars)]
		}
		return string(b)
	}
	for i, raw := range randomBytes {
		b[i] = passChars[int(raw)%len(passChars)]
	}
	return string(b)
}

func normalizeClientPassword(input string) (string, error) {
	password := strings.TrimSpace(input)
	if len(password) != generatedPasswordLen {
		return "", fmt.Errorf("пароль клиента должен содержать ровно %d символов", generatedPasswordLen)
	}
	for _, ch := range password {
		if !strings.ContainsRune(passChars, ch) {
			return "", errors.New("пароль клиента содержит недопустимые символы")
		}
	}
	return password, nil
}

var publicIP string = ""

func getPublicIP() string {
	if override := getServerPublicIPOverride(); override != "" {
		return override
	}
	if publicIP != "" {
		return publicIP
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return "YOUR_SERVER_IP"
	}
	defer resp.Body.Close()
	ipBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "YOUR_SERVER_IP"
	}
	publicIP = string(bytes.TrimSpace(ipBytes))
	return publicIP
}

func stripVkUrl(url string) string {
	url = strings.TrimSpace(url)
	if idx := strings.LastIndex(url, "/"); idx != -1 {
		url = url[idx+1:]
	}
	if idx := strings.Index(url, "?"); idx != -1 {
		url = url[:idx]
	}
	return strings.TrimSpace(url)
}

type wrapKeyEntry struct {
	identity accessIdentity
	key      []byte
}

type wrapKeyStore struct {
	mu      sync.RWMutex
	entries []wrapKeyEntry
}

func newWrapKeyStore() *wrapKeyStore {
	return &wrapKeyStore{}
}

func (s *wrapKeyStore) SetPasswords(mainPassword string, generated []string) error {
	next := make([]wrapKeyEntry, 0, len(generated)+1)
	seen := make(map[string]struct{}, len(generated)+1)

	if mainPassword != "" {
		key, err := proto.DeriveWrapKey(mainPassword)
		if err != nil {
			return err
		}
		next = append(next, wrapKeyEntry{
			identity: accessIdentity{id: "main", password: mainPassword, isMain: true},
			key:      key,
		})
		seen["main"] = struct{}{}
	}

	for _, password := range generated {
		if password == "" {
			continue
		}
		id := "pass:" + proto.WrapKeyID(password)
		if _, exists := seen[id]; exists {
			continue
		}
		key, err := proto.DeriveWrapKey(password)
		if err != nil {
			for _, entry := range next {
				proto.ZeroBytes(entry.key)
			}
			return err
		}
		next = append(next, wrapKeyEntry{
			identity: accessIdentity{id: id, password: password},
			key:      key,
		})
		seen[id] = struct{}{}
	}

	s.mu.Lock()
	old := s.entries
	s.entries = next
	s.mu.Unlock()
	for _, entry := range old {
		proto.EvictAEADCache(entry.key)
		proto.ZeroBytes(entry.key)
	}
	return nil
}

func (s *wrapKeyStore) AddPassword(password string) error {
	key, err := proto.DeriveWrapKey(password)
	if err != nil {
		return err
	}
	id := "pass:" + proto.WrapKeyID(password)

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.entries {
		if entry.identity.id == id {
			proto.ZeroBytes(key)
			return nil
		}
	}
	s.entries = append(s.entries, wrapKeyEntry{
		identity: accessIdentity{id: id, password: password},
		key:      key,
	})
	return nil
}

func (s *wrapKeyStore) RemovePassword(password string) {
	id := "pass:" + proto.WrapKeyID(password)

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, entry := range s.entries {
		if entry.identity.id != id {
			continue
		}
		proto.EvictAEADCache(entry.key)
		proto.ZeroBytes(entry.key)
		copy(s.entries[i:], s.entries[i+1:])
		s.entries[len(s.entries)-1] = wrapKeyEntry{}
		s.entries = s.entries[:len(s.entries)-1]
		return
	}
}

func (s *wrapKeyStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

func (s *wrapKeyStore) OpenControl(raw, dst []byte) ([]byte, accessIdentity, int, error) {
	if !proto.IsControlPacket(raw) {
		return nil, accessIdentity{}, 0, errors.New("wrap: non-control packet")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.entries) == 0 {
		return nil, accessIdentity{}, 0, errors.New("wrap: no active keys")
	}
	for _, entry := range s.entries {
		m, err := proto.OpenControl(entry.key, raw, dst)
		if err == nil {
			return append([]byte(nil), entry.key...), entry.identity, m, nil
		}
	}
	return nil, accessIdentity{}, 0, errors.New("wrap: auth failed")
}

func refreshWrapKeysFromDBLocked() error {
	passwords := make([]string, 0, len(db.Passwords))
	for password, entry := range db.Passwords {
		if entry != nil && !entry.IsDeactivated && !isPasswordPurgeable(entry) {
			passwords = append(passwords, password)
		}
	}
	return serverWrapKeys.SetPasswords(db.MainPassword, passwords)
}

func rememberAdminDeviceID(profile *AdminProfileEntry, deviceID string) bool {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return false
	}
	for _, existing := range profile.DeviceIDs {
		if existing == deviceID {
			return false
		}
	}
	profile.DeviceIDs = append(profile.DeviceIDs, deviceID)
	return true
}

func adminDeviceIDSet(loaded *Database) map[string]struct{} {
	result := make(map[string]struct{}, len(loaded.AdminProfile.DeviceIDs))
	for _, deviceID := range loaded.AdminProfile.DeviceIDs {
		deviceID = strings.TrimSpace(deviceID)
		if deviceID != "" {
			result[deviceID] = struct{}{}
		}
	}
	return result
}

func normalizeDNSInput(input string) (string, error) {
	parts := strings.Split(input, ",")
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value == "" {
			continue
		}
		if len(value) > 64 {
			return "", fmt.Errorf("DNS %q слишком длинный", value)
		}
		for _, r := range value {
			if !(r == '.' || r == ':' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
				return "", fmt.Errorf("DNS %q содержит недопустимые символы", value)
			}
		}
		cleaned = append(cleaned, value)
	}
	if len(cleaned) == 0 {
		return "", errors.New("DNS не должен быть пустым")
	}
	if len(cleaned) > 4 {
		return "", errors.New("укажите не больше 4 DNS через запятую")
	}
	return strings.Join(cleaned, ","), nil
}

func maskPassword(pass string) string {
	if len(pass) <= 3 {
		return pass
	}
	return pass[:3] + "****"
}

func initDB(dir, mainPass, dnsValue string) error {
	dbFile = filepath.Join(dir, "passwords.json")
	loaded, err := loadDatabaseFile(dbFile)
	firstInstall := os.IsNotExist(err)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("загрузка passwords.json: %w", err)
		}
		if _, previousErr := os.Lstat(dbFile + databasePreviousSuffix); previousErr == nil {
			return fmt.Errorf("основная база отсутствует, но найдена предыдущая копия; автоматическое создание пустой базы запрещено")
		} else if !os.IsNotExist(previousErr) {
			return fmt.Errorf("проверка предыдущей копии базы: %w", previousErr)
		}
		if strings.TrimSpace(mainPass) == "" {
			return errors.New("passwords.json отсутствует и главный пароль для первой установки не задан")
		}
		loaded = &Database{
			Passwords: make(map[string]*PasswordEntry),
			Devices:   make(map[string]*ClientDevice),
		}
	}
	db = loaded
	// Legacy units can still contain startup defaults or obsolete credentials.
	// Once a database exists, management changes from any client take priority.
	if firstInstall {
		db.MainPassword = mainPass
	}
	if db.DNS != "" {
		dnsValue = db.DNS
	}
	if dnsValue == "" {
		dnsValue = defaultDNS
	}
	normalizedDNS, err := normalizeDNSInput(dnsValue)
	if err != nil {
		return fmt.Errorf("некорректный DNS в passwords.json или параметре -dns: %w", err)
	}
	db.DNS = normalizedDNS
	setServerDNS(normalizedDNS)
	if db.MaxPasswords > 0 {
		if db.MaxPasswords > 500 {
			maxGeneratedPasswords = 500
		} else {
			maxGeneratedPasswords = db.MaxPasswords
		}
	}
	db.MaxPasswords = maxGeneratedPasswords
	if strings.TrimSpace(db.DefaultPorts) == "" {
		db.DefaultPorts = "56000,56001,9000"
	}
	if strings.TrimSpace(db.MainPassword) == "" {
		return errors.New("main_password в passwords.json пуст; запуск без явного восстановления запрещён")
	}
	setServerDefaultPorts(db.DefaultPorts)
	setServerPublicIPOverride(db.PublicIP)
	if err := saveDB(); err != nil {
		return err
	}
	if err := refreshWrapKeysFromDBLocked(); err != nil {
		return fmt.Errorf("инициализация ключей обёртки: %w", err)
	}
	return nil
}

func saveDB() error {
	if err := persistDatabaseFile(dbFile, db); err != nil {
		log.Printf("[DB] сохранение отклонено: %v", err)
		return err
	}
	return nil
}

func isPasswordExpired(entry *PasswordEntry) bool {
	return isPasswordExpiredAt(entry, time.Now().Unix())
}

func isPasswordExpiredAt(entry *PasswordEntry, nowUnix int64) bool {
	if entry == nil {
		return true
	}
	if entry.ExpiresAt == 0 {
		return false // бессрочный
	}
	return nowUnix >= entry.ExpiresAt
}

func passwordPurgeDeadline(entry *PasswordEntry) int64 {
	if entry == nil || entry.ExpiresAt == 0 || entry.PurgeAfter == 0 {
		return 0
	}
	if entry.PurgeAfter > entry.ExpiresAt {
		return entry.PurgeAfter
	}
	return entry.ExpiresAt
}

func isPasswordRetainedExpiredAt(entry *PasswordEntry, nowUnix int64) bool {
	return isPasswordExpiredAt(entry, nowUnix) && !isPasswordPurgeableAt(entry, nowUnix)
}

func isPasswordPurgeable(entry *PasswordEntry) bool {
	return isPasswordPurgeableAt(entry, time.Now().Unix())
}

func isPasswordPurgeableAt(entry *PasswordEntry, nowUnix int64) bool {
	if entry == nil {
		return true
	}
	if entry.ExpiresAt < 0 {
		return true
	}
	deadline := passwordPurgeDeadline(entry)
	return deadline > 0 && nowUnix >= deadline
}

// Manual cleanup can remove expired records without an automatic deadline,
// but must still respect an explicitly configured future retention deadline.
func isPasswordManuallyCleanableAt(entry *PasswordEntry, nowUnix int64) bool {
	return isPasswordExpiredAt(entry, nowUnix) &&
		(entry == nil || entry.PurgeAfter == 0 || isPasswordPurgeableAt(entry, nowUnix))
}

func setPasswordExpiryPreservingRetention(entry *PasswordEntry, expiresAt int64) {
	if entry == nil {
		return
	}
	retentionDuration := entry.PurgeAfter - entry.ExpiresAt
	hasPurgeDeadline := entry.ExpiresAt > 0 && entry.PurgeAfter > 0
	entry.ExpiresAt = expiresAt
	entry.PurgeAfter = 0
	if expiresAt > 0 && hasPurgeDeadline && retentionDuration >= 0 {
		purgeAfter := expiresAt + retentionDuration
		if purgeAfter >= expiresAt {
			entry.PurgeAfter = purgeAfter
		}
	}
}

func getNextIP() string {
	used := make(map[string]bool)
	for _, dev := range db.Devices {
		used[dev.IP] = true
	}
	for i := 2; i <= 250; i++ {
		ip := fmt.Sprintf("10.66.66.%d", i)
		if !used[ip] {
			return ip
		}
	}
	return ""
}

func removePeerFromWG(wgDev wgDevice, dev *ClientDevice) {
	if wgDev == nil || dev == nil || dev.PubKey == "" {
		return
	}
	pubHex, err := b64ToHex(dev.PubKey)
	if err != nil {
		return
	}
	wgDev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", pubHex))
}

func upsertPeerInWG(wgDev wgDevice, dev *ClientDevice) {
	if wgDev == nil || dev == nil || dev.PubKey == "" || dev.IP == "" {
		return
	}
	pubHex, err := b64ToHex(dev.PubKey)
	if err != nil {
		return
	}
	wgDev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\n", pubHex, dev.IP))
}

func cleanupExpiredPasswordsLocked(wgDev wgDevice) int {
	return cleanupExpiredPasswordsLockedAt(wgDev, time.Now().Unix())
}

func cleanupExpiredPasswordsLockedAt(wgDev wgDevice, nowUnix int64) int {
	removed := cleanupPasswordsLockedAt(wgDev, nowUnix, isPasswordPurgeableAt)
	removeExpiredAccessPeersLocked(wgDev, nowUnix)
	return removed
}

// Retaining client metadata must not keep its WireGuard access alive. A shared
// device remains usable when another active access or the owner still uses it.
func removeExpiredAccessPeersLocked(wgDev wgDevice, nowUnix int64) {
	if wgDev == nil {
		return
	}
	activeDevices := adminDeviceIDSet(db)
	expiredDevices := make(map[string]struct{})
	for _, entry := range db.Passwords {
		if entry == nil || entry.DeviceID == "" {
			continue
		}
		if isPasswordExpiredAt(entry, nowUnix) {
			expiredDevices[entry.DeviceID] = struct{}{}
		} else if !entry.IsDeactivated {
			activeDevices[entry.DeviceID] = struct{}{}
		}
	}
	for deviceID := range expiredDevices {
		if _, active := activeDevices[deviceID]; !active {
			removePeerFromWG(wgDev, db.Devices[deviceID])
		}
	}
}

func cleanupExpiredPasswordsManuallyLocked(wgDev wgDevice) int {
	return cleanupPasswordsLockedAt(wgDev, time.Now().Unix(), isPasswordManuallyCleanableAt)
}

func cleanupPasswordsLockedAt(wgDev wgDevice, nowUnix int64, shouldRemove func(*PasswordEntry, int64) bool) int {
	removed := 0
	adminDevices := adminDeviceIDSet(db)
	deviceCandidates := make(map[string]struct{})
	for p, entry := range db.Passwords {
		if shouldRemove(entry, nowUnix) {
			if entry != nil && entry.DeviceID != "" {
				markActiveBindUnbound(entry, entry.DeviceID, nowUnix)
				deviceCandidates[entry.DeviceID] = struct{}{}
			}
			delete(db.Passwords, p)
			serverWrapKeys.RemovePassword(p)
			removed++
		}
	}
	for deviceID := range deviceCandidates {
		if _, isAdminDevice := adminDevices[deviceID]; isAdminDevice || databaseUsesDeviceID(db, deviceID) {
			continue
		}
		removePeerFromWG(wgDev, db.Devices[deviceID])
		delete(db.Devices, deviceID)
	}
	return removed
}

func databaseUsesDeviceID(loaded *Database, deviceID string) bool {
	return databaseUsesDeviceIDExcept(loaded, deviceID, "")
}

func databaseUsesDeviceIDExcept(loaded *Database, deviceID, excludedPassword string) bool {
	if loaded == nil || deviceID == "" {
		return false
	}
	for password, entry := range loaded.Passwords {
		if excludedPassword != "" && password == excludedPassword {
			continue
		}
		if entry != nil && entry.DeviceID == deviceID {
			return true
		}
	}
	return false
}

func cleanupExpiredPasswords(wgDev wgDevice) int {
	dbMutex.Lock()
	defer dbMutex.Unlock()
	removed := cleanupExpiredPasswordsLocked(wgDev)
	if removed > 0 {
		if err := saveDB(); err != nil {
			log.Printf("[DB] не удалось сохранить очистку истёкших записей: %v", err)
		}
	}
	return removed
}

func cleanupExpiredPasswordsManually(wgDev wgDevice) int {
	dbMutex.Lock()
	defer dbMutex.Unlock()
	removed := cleanupExpiredPasswordsManuallyLocked(wgDev)
	if removed > 0 {
		if err := saveDB(); err != nil {
			log.Printf("[DB] не удалось сохранить ручную очистку истёкших записей: %v", err)
		}
	}
	return removed
}

func cleanDeviceInfoText(value string, limit int) string {
	value = strings.TrimSpace(value)
	value = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, value)
	if limit > 0 && len(value) > limit {
		value = value[:limit]
	}
	return value
}

func parseDeviceInfoPayload(raw string) deviceInfoPayload {
	var info deviceInfoPayload
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return info
	}
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		return deviceInfoPayload{}
	}
	info.Name = cleanDeviceInfoText(info.Name, 80)
	info.Manufacturer = cleanDeviceInfoText(info.Manufacturer, 40)
	info.Brand = cleanDeviceInfoText(info.Brand, 40)
	info.Model = cleanDeviceInfoText(info.Model, 80)
	info.AndroidVersion = cleanDeviceInfoText(info.AndroidVersion, 24)
	info.ABI = cleanDeviceInfoText(info.ABI, 32)
	info.AppVersion = cleanDeviceInfoText(info.AppVersion, 32)
	info.Locale = cleanDeviceInfoText(info.Locale, 32)
	info.Country = cleanDeviceInfoText(info.Country, 32)
	info.TimeZone = cleanDeviceInfoText(info.TimeZone, 64)
	if info.SDK < 0 || info.SDK > 1000 {
		info.SDK = 0
	}
	return info
}

func remoteIPFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

func applyDeviceInfo(dev *ClientDevice, info deviceInfoPayload, remoteIP string, now int64) {
	if dev == nil {
		return
	}
	if info.Name != "" {
		dev.Name = info.Name
	}
	if info.Manufacturer != "" {
		dev.Manufacturer = info.Manufacturer
	}
	if info.Brand != "" {
		dev.Brand = info.Brand
	}
	if info.Model != "" {
		dev.Model = info.Model
	}
	if info.AndroidVersion != "" {
		dev.AndroidVersion = info.AndroidVersion
	}
	if info.SDK > 0 {
		dev.SDK = info.SDK
	}
	if info.ABI != "" {
		dev.ABI = info.ABI
	}
	if info.AppVersion != "" {
		dev.AppVersion = info.AppVersion
	}
	if info.Locale != "" {
		dev.Locale = info.Locale
	}
	if info.Country != "" {
		dev.Country = info.Country
	}
	if info.TimeZone != "" {
		dev.TimeZone = info.TimeZone
	}
	if remoteIP != "" {
		dev.RemoteIP = remoteIP
	}
	dev.LastSeenAt = now
}

func deviceDisplayNameFromInfo(deviceID string, info deviceInfoPayload) string {
	if info.Name != "" {
		return info.Name
	}
	parts := []string{}
	if info.Manufacturer != "" {
		parts = append(parts, info.Manufacturer)
	}
	if info.Model != "" {
		parts = append(parts, info.Model)
	}
	name := strings.TrimSpace(strings.Join(parts, " "))
	if name != "" {
		return name
	}
	if deviceID != "" {
		return deviceID
	}
	return "unknown"
}

func deviceDisplayName(dev *ClientDevice) string {
	if dev == nil {
		return ""
	}
	if strings.TrimSpace(dev.Name) != "" {
		return dev.Name
	}
	parts := []string{}
	if strings.TrimSpace(dev.Manufacturer) != "" {
		parts = append(parts, dev.Manufacturer)
	}
	if strings.TrimSpace(dev.Model) != "" {
		parts = append(parts, dev.Model)
	}
	name := strings.TrimSpace(strings.Join(parts, " "))
	if name != "" {
		return name
	}
	return dev.DeviceID
}

func appendBindHistory(entry *PasswordEntry, event BindHistoryEntry) {
	if entry == nil {
		return
	}
	if event.EventAt == 0 {
		event.EventAt = time.Now().Unix()
	}
	entry.BindHistory = append(entry.BindHistory, event)
	if len(entry.BindHistory) > 50 {
		entry.BindHistory = entry.BindHistory[len(entry.BindHistory)-50:]
	}
}

func markActiveBindUnbound(entry *PasswordEntry, deviceID string, ts int64) {
	if entry == nil || deviceID == "" {
		return
	}
	for i := len(entry.BindHistory) - 1; i >= 0; i-- {
		h := &entry.BindHistory[i]
		if h.DeviceID == deviceID && h.Status == "active" && h.UnboundAt == 0 {
			h.Status = "unbound"
			h.UnboundAt = ts
			h.EventAt = ts
			return
		}
	}
}

func expiredPasswordJanitor(ctx context.Context, wgDev wgDevice) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if removed := cleanupExpiredPasswords(wgDev); removed > 0 {
				log.Printf("[DB] Удалено истёкших паролей: %d", removed)
			}
		}
	}
}

func syncPersistedPeersToWG(_ wgDevice) {
	dbMutex.Lock()
	defer dbMutex.Unlock()
	count := 0
	for _, dev := range db.Devices {
		if dev.PubKey != "" && dev.IP != "" {
			count++
		}
	}
	if count > 0 {
		log.Printf("[WG] Сохранённых устройств: %d; peer'ы добавятся при новом GETCONF", count)
	}
}

// ==================== Пул буферов ====================

var bufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 2048)
		return &b
	},
}

func getBuf() *[]byte  { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { bufPool.Put(b) }

// ==================== Оптимизация ====================

// ==================== Статистика ====================

var (
	totalBytesFromClient int64
	totalBytesToClient   int64
	activeConns          int32
	totalConns           int64
	natType              string = "Инициализация..."
	serverStartTime      time.Time
)

const trafficHistoryDays = 400

func trafficDayKey(t time.Time) string {
	return t.Format("2006-01-02")
}

func addTrafficBucket(buckets []TrafficBucket, day string, downBytes, upBytes int64) []TrafficBucket {
	if downBytes == 0 && upBytes == 0 {
		return buckets
	}
	for i := range buckets {
		if buckets[i].Date == day {
			buckets[i].DownBytes += downBytes
			buckets[i].UpBytes += upBytes
			return pruneTrafficBuckets(buckets, time.Now())
		}
	}
	buckets = append(buckets, TrafficBucket{
		Date:      day,
		DownBytes: downBytes,
		UpBytes:   upBytes,
	})
	return pruneTrafficBuckets(buckets, time.Now())
}

func pruneTrafficBuckets(buckets []TrafficBucket, now time.Time) []TrafficBucket {
	if len(buckets) == 0 {
		return buckets
	}
	cutoff := now.AddDate(0, 0, -trafficHistoryDays).Format("2006-01-02")
	write := 0
	for _, bucket := range buckets {
		if bucket.Date >= cutoff {
			buckets[write] = bucket
			write++
		}
	}
	return buckets[:write]
}

func addTrafficLocked(password string, isMainPassword bool, downBytes, upBytes int64) bool {
	if password == "" {
		return true
	}
	day := trafficDayKey(time.Now())
	if isMainPassword {
		db.AdminDownBytes += downBytes
		db.AdminUpBytes += upBytes
		db.AdminTraffic = addTrafficBucket(db.AdminTraffic, day, downBytes, upBytes)
		atomic.StoreInt32(&dbTrafficDirty, 1)
		return true
	}
	entry, ok := db.Passwords[password]
	if !ok || entry == nil || isPasswordExpired(entry) || entry.IsDeactivated {
		return false
	}
	entry.DownBytes += downBytes
	entry.UpBytes += upBytes
	entry.Traffic = addTrafficBucket(entry.Traffic, day, downBytes, upBytes)
	atomic.StoreInt32(&dbTrafficDirty, 1)
	return true
}

func statsLoop(ctx context.Context, configDir string) {
	serverStartTime = time.Now()
	statsFile := filepath.Join(configDir, "server.log")
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	defer func() {
		flushAccessTraffic()
		dbMutex.Lock()
		if atomic.SwapInt32(&dbTrafficDirty, 0) == 1 {
			if err := saveDB(); err != nil {
				atomic.StoreInt32(&dbTrafficDirty, 1)
			}
		}
		dbMutex.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			flushAccessTraffic()
			fromC := atomic.LoadInt64(&totalBytesFromClient)
			toC := atomic.LoadInt64(&totalBytesToClient)
			active := atomic.LoadInt32(&activeConns)
			total := atomic.LoadInt64(&totalConns)
			uptime := time.Since(serverStartTime)

			log.Printf("[СТАТ] Активных: %d | Всего: %d | CPU: %.1f%% | RAM: %.1f%% | NAT: %s | ↑%.2f МБ | ↓%.2f МБ",
				active, total, runtimeCPUPercent(), runtimeMemoryPercent(), natType,
				float64(fromC)/1024/1024,
				float64(toC)/1024/1024,
			)

			// Пишем server.log
			dbMutex.Lock()
			numPasswords := len(db.Passwords)
			numDevices := len(db.Devices)
			if atomic.SwapInt32(&dbTrafficDirty, 0) == 1 {
				if err := saveDB(); err != nil {
					atomic.StoreInt32(&dbTrafficDirty, 1)
				}
			}
			dbMutex.Unlock()

			uptimeStr := formatUptime(uptime)
			downGB := float64(toC) / (1024 * 1024 * 1024)
			upGB := float64(fromC) / (1024 * 1024 * 1024)

			statsJSON, _ := json.Marshal(map[string]interface{}{
				"active":    active,
				"total":     total,
				"nat":       natType,
				"uptime":    uptimeStr,
				"down_gb":   fmt.Sprintf("%.2f", downGB),
				"up_gb":     fmt.Sprintf("%.2f", upGB),
				"passwords": numPasswords,
				"devices":   numDevices,
				"timestamp": time.Now().Unix(),
			})
			os.WriteFile(statsFile, statsJSON, 0644)
		}
	}
}

func formatUptime(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dд %dч %dм", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dч %dм", hours, mins)
	}
	return fmt.Sprintf("%dм", mins)
}

// ==================== Утилиты ====================

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runCmdSilent(name string, args ...string) string {
	out, _ := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out))
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func isNetTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// ==================== Ключи ====================

type wgKeys struct {
	serverPrivate, serverPublic, clientPrivate, clientPublic string
}

func b64ToHex(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	if len(b) != 32 {
		return "", fmt.Errorf("key length %d != 32", len(b))
	}
	return hex.EncodeToString(b), nil
}

func generateKeyPair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub), nil
}

func loadOrGenerateKeys(dir string) (*wgKeys, error) {
	f := filepath.Join(dir, "wg-keys.dat")
	if info, err := os.Lstat(f); err == nil {
		if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 4096 {
			return nil, errors.New("wg-keys.dat должен быть обычным непустым файлом допустимого размера")
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("чтение wg-keys.dat: %w", err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) != 4 {
			return nil, errors.New("wg-keys.dat должен содержать ровно четыре ключа")
		}
		keys := &wgKeys{
			serverPrivate: strings.TrimSpace(lines[0]),
			serverPublic:  strings.TrimSpace(lines[1]),
			clientPrivate: strings.TrimSpace(lines[2]),
			clientPublic:  strings.TrimSpace(lines[3]),
		}
		for _, k := range []string{keys.serverPrivate, keys.serverPublic,
			keys.clientPrivate, keys.clientPublic} {
			if _, err := b64ToHex(k); err != nil {
				return nil, fmt.Errorf("wg-keys.dat содержит некорректный ключ: %w", err)
			}
		}
		log.Printf("[WG] Ключи загружены из %s", f)
		return keys, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("проверка wg-keys.dat: %w", err)
	}
	if len(db.Passwords) != 0 || len(db.Devices) != 0 || len(db.AdminProfile.DeviceIDs) != 0 {
		return nil, errors.New("wg-keys.dat отсутствует при существующих доступах или устройствах; автоматическая замена ключей запрещена")
	}
	log.Println("[WG] Генерирую новые ключи...")
	sPriv, sPub, err := generateKeyPair()
	if err != nil {
		return nil, err
	}
	cPriv, cPub, err := generateKeyPair()
	if err != nil {
		return nil, err
	}
	keys := &wgKeys{sPriv, sPub, cPriv, cPub}
	if err := ensurePrivateDatabaseDirectory(dir); err != nil {
		return nil, err
	}
	if err := writeSyncedFileAtomically(f, []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n",
		keys.serverPrivate, keys.serverPublic,
		keys.clientPrivate, keys.clientPublic)), 0600); err != nil {
		return nil, fmt.Errorf("сохранение новых WireGuard-ключей: %w", err)
	}
	log.Printf("[WG] Ключи сохранены в %s", f)
	return keys, nil
}

// ==================== WireGuard ====================

func startUserspaceWG(keys *wgKeys, wgPort int) (*device.Device, error) {
	if err := ensureServerInterfaceAvailable(); err != nil {
		return nil, err
	}

	tunDev, err := tun.CreateTUN(wgIfaceName, wgMTU)
	if err != nil {
		return nil, fmt.Errorf("CreateTUN: %w", err)
	}

	ifaceName, err := tunDev.Name()
	if err != nil {
		tunDev.Close()
		return nil, fmt.Errorf("TUN name: %w", err)
	}

	logger := device.NewLogger(device.LogLevelError, "[WG] ")
	bind := conn.NewDefaultBind()
	dev := device.NewDevice(tunDev, bind, logger)

	serverPrivHex, _ := b64ToHex(keys.serverPrivate)

	if err := dev.IpcSet(fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\n",
		serverPrivHex, wgPort,
	)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("IpcSet: %w", err)
	}

	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("device.Up: %w", err)
	}

	if err := configureInterface(ifaceName); err != nil {
		dev.Close()
		return nil, err
	}

	if err := setupFullConeNAT(ifaceName); err != nil {
		dev.Close()
		return nil, err
	}

	go func() {
		uapiFile, err := ipc.UAPIOpen(ifaceName)
		if err != nil {
			return
		}
		uapi, err := ipc.UAPIListen(ifaceName, uapiFile)
		if err != nil {
			return
		}
		defer uapi.Close()
		for {
			c, err := uapi.Accept()
			if err != nil {
				return
			}
			go dev.IpcHandle(c)
		}
	}()

	log.Printf("[WG] Запущен на порту %d", wgPort)
	return dev, nil
}

func configureInterface(ifaceName string) error {
	for _, cmd := range [][]string{
		{"ip", "addr", "add", wgServerCIDR, "dev", ifaceName},
		{"ip", "link", "set", "mtu", fmt.Sprintf("%d", wgMTU), "dev", ifaceName},
		{"ip", "link", "set", ifaceName, "up"},
	} {
		out, err := runCmd(cmd[0], cmd[1:]...)
		if err != nil && !strings.Contains(out, "File exists") {
			return fmt.Errorf("%s: %s", strings.Join(cmd, " "), out)
		}
	}
	return nil
}

func buildClientConfig(serverPublic, clientPrivate, clientIP, clientPort string) string {
	return fmt.Sprintf(`# WDTT_SERVER_VERSION=%s
[Interface]
PrivateKey = %s
Address = %s/32
DNS = %s
MTU = %d

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:%s
PersistentKeepalive = %d`,
		wdttServerVersion, clientPrivate, clientIP, getServerDNS(), wgMTU,
		serverPublic, clientPort, keepalive,
	)
}

// ==================== Main ====================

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
		dtls, err := strconv.Atoi(port)
		if err != nil || dtls < 1 || dtls > 65535 || *wgPort < 1 || *wgPort > 65535 || dtls == *wgPort {
			log.Fatal("[NAT] Некорректные UDP-порты firewall")
		}
		serverNetworkInputPorts = [2]int{dtls, *wgPort}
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

	// Host-wide TCP/UDP tuning belongs to the server operator. In particular,
	// do not change another service's congestion control or socket defaults.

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

// ==================== Обработка соединений ====================

type serverSessionSender struct {
	conn      net.PacketConn
	remote    net.Addr
	key       []byte
	obfsCfg   *proto.ObfsConfig
	obfsWrite *proto.ObfsState

	mu  sync.Mutex
	buf []byte
}

func newServerSessionSender(conn net.PacketConn, remote net.Addr, key []byte) *serverSessionSender {
	return &serverSessionSender{
		conn:      conn,
		remote:    remote,
		key:       key,
		obfsCfg:   proto.NewObfsConfig(),
		obfsWrite: proto.NewObfsState(),
		buf:       make([]byte, 0, 2048),
	}
}

func (s *serverSessionSender) sendControl(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, err := proto.SealControl(s.buf[:0], s.key, payload, s.obfsCfg, s.obfsWrite)
	if err != nil {
		return err
	}
	s.buf = wire[:0]
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = s.conn.WriteTo(wire, s.remote)
	_ = s.conn.SetWriteDeadline(time.Time{})
	return err
}

func (s *serverSessionSender) sendData(wgPacket []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, err := proto.MaskData(s.buf[:0], s.key, wgPacket, s.obfsCfg, s.obfsWrite)
	if err != nil {
		return err
	}
	s.buf = wire[:0]
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = s.conn.WriteTo(wire, s.remote)
	_ = s.conn.SetWriteDeadline(time.Time{})
	return err
}

func denyExpiredAccess(sender *serverSessionSender, identity accessIdentity, request string) {
	if sender == nil || !identity.valid() || identity.isMain {
		return
	}
	if !strings.HasPrefix(request, "GETCONF:") {
		return
	}
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(request, "GETCONF:")), "|")
	if len(parts) < 3 || parts[2] != identity.password {
		_ = sender.sendControl([]byte("DENIED:wrong_password"))
		return
	}
	_ = sender.sendControl([]byte("DENIED:expired"))
}

type parsedGetConf struct {
	clientPort       string
	deviceID         string
	password         string
	deviceInfo       deviceInfoPayload
	transportSession string
	workerRef        []proto.Worker
}

func parseGetConfRequest(raw string) (parsedGetConf, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "GETCONF:") {
		return parsedGetConf{}, false
	}
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(trimmed, "GETCONF:")), "|")
	req := parsedGetConf{
		clientPort: "9000",
		deviceID:   "unknown",
	}
	if len(parts) > 0 {
		req.clientPort = parts[0]
	}
	if len(parts) > 1 {
		req.deviceID = parts[1]
	}
	if len(parts) > 2 {
		req.password = parts[2]
	}
	if len(parts) > 3 {
		req.deviceInfo = parseDeviceInfoPayload(parts[3])
	}
	if len(parts) > 4 {
		req.transportSession = strings.TrimSpace(parts[4])
	}
	if len(parts) > 5 {
		ref, valid := proto.ParseWorker(parts[5])
		if !valid || req.transportSession == "" {
			return parsedGetConf{}, false
		}
		req.workerRef = append(req.workerRef, ref)
	}
	return req, true
}

func authorizeGetConf(req parsedGetConf, identity accessIdentity, remoteIP string, keys *wgKeys) (*ClientDevice, string, string, bool) {
	if req.password != identity.password {
		atomic.AddInt64(&handshakeFailures, 1)
		return nil, "DENIED:wrong_password", "", false
	}
	nowUnix := time.Now().Unix()

	dbMutex.Lock()
	defer dbMutex.Unlock()

	isMainPass := req.password != "" && req.password == db.MainPassword
	entry, isGenPass := db.Passwords[req.password]
	valid := isMainPass || (isGenPass && !isPasswordExpired(entry))

	if valid && isGenPass && entry.IsDeactivated {
		log.Printf("[WG] Отказ: пароль %s деактивирован, устройство %s", maskPassword(req.password), deviceLogRef(req.deviceID))
		return nil, "DENIED:deactivated", "", false
	}
	if valid && isGenPass && entry.DeviceID != "" && entry.DeviceID != req.deviceID {
		prevLen := len(entry.BindHistory)
		appendBindHistory(entry, BindHistoryEntry{
			DeviceID:   req.deviceID,
			DeviceName: deviceDisplayNameFromInfo(req.deviceID, req.deviceInfo),
			RemoteIP:   remoteIP,
			Country:    req.deviceInfo.Country,
			EventAt:    nowUnix,
			Status:     "denied_mismatch",
			Note:       "пароль уже привязан к другому устройству",
		})
		if err := saveDB(); err != nil {
			entry.BindHistory = entry.BindHistory[:prevLen]
		}
		log.Printf("[WG] Отказ: пароль %s уже привязан; сохранённое устройство %s, запрос %s",
			maskPassword(req.password), deviceLogRef(entry.DeviceID), deviceLogRef(req.deviceID))
		return nil, "DENIED:device_mismatch", "", false
	}
	if !valid {
		if isGenPass && isPasswordExpired(entry) {
			log.Printf("[WG] Отказ: пароль %s истёк, устройство %s", maskPassword(req.password), deviceLogRef(req.deviceID))
			return nil, "DENIED:expired", "", false
		}
		log.Printf("[WG] Отказ (неверный пароль), устройство %s", deviceLogRef(req.deviceID))
		return nil, "DENIED:wrong_password", "", false
	}

	newlyBound := false
	previousDeviceID := ""
	previousHistoryLength := 0
	previousAdminDeviceIDs := append([]string(nil), db.AdminProfile.DeviceIDs...)
	if entry != nil {
		previousDeviceID = entry.DeviceID
		previousHistoryLength = len(entry.BindHistory)
	}
	if isGenPass && entry.DeviceID == "" {
		entry.DeviceID = req.deviceID
		newlyBound = true
		log.Printf("[WG] Пароль %s привязан к устройству %s", maskPassword(req.password), deviceLogRef(req.deviceID))
	}
	if isMainPass {
		rememberAdminDeviceID(&db.AdminProfile, req.deviceID)
	}

	dev, exists := db.Devices[req.deviceID]
	var previousDevice ClientDevice
	if exists && dev != nil {
		previousDevice = *dev
	}
	if !exists {
		dev = &ClientDevice{DeviceID: req.deviceID, IP: getNextIP()}
		privB64, pubB64, keyErr := generateKeyPair()
		if keyErr == nil && dev.IP != "" {
			dev.PrivKey = privB64
			dev.PubKey = pubB64
			applyDeviceInfo(dev, req.deviceInfo, remoteIP, nowUnix)
			db.Devices[req.deviceID] = dev
			log.Printf("[WG] Новое устройство %s", deviceLogRef(req.deviceID))
		} else {
			dev = nil
		}
	} else {
		applyDeviceInfo(dev, req.deviceInfo, remoteIP, nowUnix)
	}
	if dev == nil {
		return nil, "NOCONF", "", false
	}
	if newlyBound {
		appendBindHistory(entry, BindHistoryEntry{
			DeviceID:   req.deviceID,
			DeviceName: deviceDisplayName(dev),
			DeviceIP:   dev.IP,
			RemoteIP:   dev.RemoteIP,
			Country:    dev.Country,
			BoundAt:    nowUnix,
			EventAt:    nowUnix,
			Status:     "active",
		})
	}
	if err := saveDB(); err != nil {
		if exists {
			*dev = previousDevice
		} else {
			delete(db.Devices, req.deviceID)
		}
		if entry != nil {
			entry.DeviceID = previousDeviceID
			entry.BindHistory = entry.BindHistory[:previousHistoryLength]
		}
		db.AdminProfile.DeviceIDs = previousAdminDeviceIDs
		return nil, "DENIED:server_storage", "", false
	}
	snapshot := *dev
	return &snapshot, "", buildClientConfig(keys.serverPublic, dev.PrivKey, dev.IP, req.clientPort), true
}

func authenticateInitialControl(ctx context.Context, clientConn net.PacketConn, remoteAddr net.Addr) ([]byte, accessIdentity, []byte, bool) {
	wireBuf := make([]byte, 4096)
	plainBuf := make([]byte, 4096)
	_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _, err := clientConn.ReadFrom(wireBuf)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, accessIdentity{}, nil, false
	}

	key, identity, m, err := serverWrapKeys.OpenControl(wireBuf[:n], plainBuf)
	if err != nil {
		failures := atomic.AddInt64(&handshakeFailures, 1)
		if failures <= 5 || failures%100 == 0 {
			log.Printf("[WRAP] Отказ: RTP AEAD auth failed from %s (%v)", remoteAddr, err)
		}
		return nil, accessIdentity{}, nil, false
	}
	return key, identity, append([]byte(nil), plainBuf[:m]...), true
}

func watchAccessExpiry(ctx context.Context, cancel context.CancelFunc, identity accessIdentity) {
	if _, limited := accessIdentityExpiryUnix(identity); !limited {
		return
	}
	go func() {
		for {
			expiresAt, stillLimited := accessIdentityExpiryUnix(identity)
			if !stillLimited {
				return
			}
			delay := max(time.Duration(0), time.Until(time.Unix(expiresAt, 0)))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return
			case <-timer.C:
			}
			if !accessIdentityIsActive(identity) {
				cancel()
				return
			}
		}
	}()
}

func handleConn(ctx context.Context, clientConn net.PacketConn, remoteAddr net.Addr, wgEndpoint string, wgDev wgDevice, keys *wgKeys) {
	atomic.AddInt64(&totalConns, 1)

	hctx, hcancel := context.WithTimeout(ctx, 20*time.Second)
	releaseHandshake, acquired := acquireHandshake(hctx)
	hcancel()
	if !acquired {
		return
	}

	wrapKey, identity, initialReq, ok := authenticateInitialControl(ctx, clientConn, remoteAddr)
	releaseHandshake()
	if !ok {
		return
	}
	defer proto.ZeroBytes(wrapKey)

	sender := newServerSessionSender(clientConn, remoteAddr, wrapKey)

	switch currentAccessIdentityState(identity) {
	case accessIdentityExpired:
		denyExpiredAccess(sender, identity, string(initialReq))
		return
	case accessIdentityActive:
	default:
		return
	}

	req, ok := parseGetConfRequest(string(initialReq))
	if !ok {
		return
	}

	connDevice, denial, configResponse, authorized := authorizeGetConf(req, identity, remoteIPFromAddr(remoteAddr), keys)
	if !authorized {
		if denial != "" {
			_ = sender.sendControl([]byte(denial))
		}
		return
	}

	var runtimeLease *accessRuntime
	var workerLease *accessWorkerLease
	var releaseWorker func()
	if req.transportSession != "" {
		runtimeLease, workerLease, releaseWorker, ok = acquireAccessWorkerForSession(
			identity, clientConn, req.deviceID, req.transportSession, req.workerRef...,
		)
	} else {
		runtimeLease, workerLease, releaseWorker, ok = acquireAccessWorkerSession(identity, clientConn)
	}
	if !ok {
		if maxWorkers := configuredAccessWorkerLimit(); maxWorkers > 0 {
			_ = sender.sendControl([]byte(fmt.Sprintf("POLICY:max_workers=%d", maxWorkers)))
		}
		return
	}
	defer releaseWorker()

	if err := sender.sendControl([]byte(configResponse)); err != nil {
		return
	}

	atomic.AddInt32(&activeConns, 1)
	defer atomic.AddInt32(&activeConns, -1)

	relay, relayAttachment, relayErr := acquireDeviceWGRelay(connDevice.DeviceID, wgEndpoint)
	if relayErr != nil {
		return
	}
	defer relay.release(relayAttachment)

	if !accessIdentityIsActive(identity) {
		return
	}
	if workerLease != nil {
		relayAttachment.lease.Store(workerLease)
	}
	upsertPeerInWG(wgDev, connDevice)

	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	if relayAttachment.queue != nil {
		go relayAttachment.queue.run(pctx, "server_downlink", "standard")
	}
	watchAccessExpiry(pctx, pcancel, identity)
	context.AfterFunc(pctx, func() { _ = clientConn.SetDeadline(time.Now()) })

	var proxyWg sync.WaitGroup
	proxyWg.Add(2)
	go relayClientToWG(pctx, pcancel, &proxyWg, clientConn, sender, wrapKey, identity, runtimeLease, relay, relayAttachment, initialReq, configResponse)
	go relayWGToClient(pctx, pcancel, &proxyWg, sender, identity, runtimeLease, relayAttachment)
	proxyWg.Wait()
}

func relayClientToWG(
	pctx context.Context,
	pcancel context.CancelFunc,
	proxyWg *sync.WaitGroup,
	clientConn net.PacketConn,
	sender *serverSessionSender,
	wrapKey []byte,
	identity accessIdentity,
	runtimeLease *accessRuntime,
	relay *deviceWGRelay,
	relayAttachment *deviceWGAttachment,
	initialReq []byte,
	configResponse string,
) {
	defer proxyWg.Done()
	defer pcancel()
	wireBuf := getBuf()
	plainBuf := getBuf()
	defer putBuf(wireBuf)
	defer putBuf(plainBuf)

	lastAccessCheck := time.Now()
	for {
		if pctx.Err() != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(clientIdleTimeout))
		nn, _, err := clientConn.ReadFrom(*wireBuf)
		if err != nil {
			return
		}
		raw := (*wireBuf)[:nn]
		if proto.IsControlPacket(raw) {
			m, openErr := proto.OpenControl(wrapKey, raw, *plainBuf)
			if openErr != nil {
				continue
			}
			ctrl := (*plainBuf)[:m]
			switch {
			case len(ctrl) == 1 && ctrl[0] == proto.KeepaliveByte:
				if err := sender.sendControl([]byte{proto.KeepaliveByte}); err != nil {
					return
				}
			case bytes.Equal(ctrl, initialReq):
				if err := sender.sendControl([]byte(configResponse)); err != nil {
					return
				}
			case bytes.HasPrefix(ctrl, []byte("GETCONF:")):
				return
			}
			continue
		}

		m, unmaskErr := proto.UnmaskData(wrapKey, raw, *plainBuf)
		if unmaskErr != nil || !proto.IsWireGuardPacket((*plainBuf)[:m]) {
			continue
		}
		if relayAttachment.queue != nil {
			relayAttachment.queue.received.Add(uint64(m))
		}
		if time.Since(lastAccessCheck) >= 5*time.Second {
			if !accessIdentityIsActive(identity) {
				return
			}
			lastAccessCheck = time.Now()
		}
		if err := runtimeLease.upload.wait(pctx, m); err != nil {
			return
		}
		if err := relay.writeFrom(relayAttachment, (*plainBuf)[:m]); err != nil {
			return
		}
		atomic.AddInt64(&totalBytesFromClient, int64(m))
		recordAccessTraffic(runtimeLease, 0, int64(m))
	}
}

func relayWGToClient(
	pctx context.Context,
	pcancel context.CancelFunc,
	proxyWg *sync.WaitGroup,
	sender *serverSessionSender,
	identity accessIdentity,
	runtimeLease *accessRuntime,
	relayAttachment *deviceWGAttachment,
) {
	defer proxyWg.Done()
	defer pcancel()
	lastAccessCheck := time.Now()
	for {
		if pctx.Err() != nil {
			return
		}
		packet, ok := relayAttachment.takeData(pctx)
		if !ok {
			return
		}
		nn := len(packet)
		if time.Since(lastAccessCheck) >= 5*time.Second {
			if !accessIdentityIsActive(identity) {
				return
			}
			lastAccessCheck = time.Now()
		}
		if err := runtimeLease.download.wait(pctx, nn); err != nil {
			return
		}
		writeStarted := time.Now()
		err := sender.sendData(packet)
		if relayAttachment.queue != nil {
			relayAttachment.queue.noteWrite(writeStarted, nn, err)
		}
		if err != nil {
			return
		}
		atomic.AddInt64(&totalBytesToClient, int64(nn))
		recordAccessTraffic(runtimeLease, int64(nn), 0)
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
