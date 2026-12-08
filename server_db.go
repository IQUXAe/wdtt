package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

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
	Ports          string                     `json:"ports,omitempty"` // "transport,wg,tun"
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
	Ports           string                     `json:"ports,omitempty"`      // "transport,wg,tun"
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

const defaultMaxGeneratedPasswords = 50

var (
	db                    *Database
	dbMutex               sync.Mutex
	dbFile                string
	dbTrafficDirty        int32
	serverDNS             atomic.Value
	maxGeneratedPasswords = defaultMaxGeneratedPasswords
)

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
