package main

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
	"wdtt.local/proto"
)

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func removePeerFromWG(wgDev wgDevice, publicKey string) error {
	if wgDev == nil || publicKey == "" {
		return nil
	}
	pubHex, err := proto.WGKeyToHex(publicKey)
	if err != nil {
		return err
	}
	return wgDev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", pubHex))
}

func upsertPeerInWG(wgDev wgDevice, peer PeerConfig) error {
	if wgDev == nil || peer.PublicKey == "" || peer.Address == "" {
		return nil
	}
	pubHex, err := proto.WGKeyToHex(peer.PublicKey)
	if err != nil {
		return err
	}
	addr, err := proto.NormalizeClientAddress(peer.Address)
	if err != nil {
		return err
	}
	return wgDev.IpcSet(fmt.Sprintf("public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s\n", pubHex, addr))
}

func syncPeersToWG(wgDev wgDevice, desired []PeerConfig, applied map[string]PeerConfig) map[string]PeerConfig {
	next := make(map[string]PeerConfig, len(desired))
	addedOrUpdated, removed := 0, 0

	desiredMap := make(map[string]PeerConfig, len(desired))
	for _, peer := range desired {
		desiredMap[peer.PublicKey] = peer
	}
	for pubKey, prev := range applied {
		if _, keep := desiredMap[pubKey]; keep {
			continue
		}
		if err := removePeerFromWG(wgDev, prev.PublicKey); err != nil {
			log.Printf("[WG] Ошибка удаления пира %s: %v", prev.Name, err)
			next[pubKey] = prev
			continue
		}
		removed++
	}
	for _, peer := range desired {
		prev, exists := applied[peer.PublicKey]
		if !exists || prev.Address != peer.Address {
			if err := upsertPeerInWG(wgDev, peer); err != nil {
				log.Printf("[WG] Ошибка добавления пира %s: %v", peer.Name, err)
				if exists {
					next[peer.PublicKey] = prev
				}
				continue
			}
			addedOrUpdated++
		}
		next[peer.PublicKey] = peer
	}
	if addedOrUpdated > 0 || removed > 0 || applied == nil {
		log.Printf("[WG] Пиры синхронизированы: всего=%d (+%d/-%d)", len(next), addedOrUpdated, removed)
	}
	return next
}

type userspaceWGDevice struct {
	dev    *device.Device
	uapi   net.Listener
	uapiWg *sync.WaitGroup
}

func (d *userspaceWGDevice) IpcSet(cfg string) error {
	return d.dev.IpcSet(cfg)
}

func (d *userspaceWGDevice) Close() {
	if d.uapi != nil {
		_ = d.uapi.Close()
	}
	if d.dev != nil {
		d.dev.Close()
	}
	if d.uapiWg != nil {
		d.uapiWg.Wait()
	}
}

func startUserspaceUAPI(ifaceName string, dev *device.Device, wg *sync.WaitGroup) net.Listener {
	uapiFile, err := ipc.UAPIOpen(ifaceName)
	if err != nil {
		return nil
	}
	uapi, err := ipc.UAPIListen(ifaceName, uapiFile)
	if err != nil {
		_ = uapiFile.Close()
		return nil
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, acceptErr := uapi.Accept()
			if acceptErr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				dev.IpcHandle(conn)
			}(c)
		}
	}()
	return uapi
}

func startUserspaceWG(serverPrivateKey string, wgPort, wgMTU int) (wgDevice, error) {
	if err := ensureServerInterfaceAvailable(); err != nil {
		return nil, err
	}
	if wgMTU < proto.MinMTU || wgMTU > proto.MaxMTU {
		wgMTU = defaultWGMTU
	}
	tunDev, err := tun.CreateTUN(wgIfaceName, wgMTU)
	if err != nil {
		return nil, fmt.Errorf("CreateTUN: %w", err)
	}
	ifaceName, err := tunDev.Name()
	if err != nil {
		_ = tunDev.Close()
		return nil, fmt.Errorf("TUN name: %w", err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "[WG] "))
	serverPrivHex, err := proto.WGKeyToHex(serverPrivateKey)
	if err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", serverPrivHex, wgPort)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("device.Up: %w", err)
	}
	if err := configureInterface(ifaceName, wgMTU); err != nil {
		dev.Close()
		return nil, err
	}
	if err := setupFullConeNAT(ifaceName); err != nil {
		dev.Close()
		return nil, err
	}
	uapiWg := &sync.WaitGroup{}
	uapi := startUserspaceUAPI(ifaceName, dev, uapiWg)
	log.Printf("[WG] Запущен на порту %d (MTU=%d)", wgPort, wgMTU)
	return &userspaceWGDevice{dev: dev, uapi: uapi, uapiWg: uapiWg}, nil
}

func configureInterface(ifaceName string, wgMTU int) error {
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
