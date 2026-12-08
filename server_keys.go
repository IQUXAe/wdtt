package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
	"wdtt.local/proto"
)

type wrapKeyEntry struct {
	identity accessIdentity
	key      []byte
}

type wrapKeyStore struct {
	mu      sync.RWMutex
	entries []wrapKeyEntry
}

var serverWrapKeys = newWrapKeyStore()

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
