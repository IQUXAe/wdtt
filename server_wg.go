package main

import (
	"fmt"
	"log"
	"os/exec"
	"strings"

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
	pubHex, err := b64ToHex(publicKey)
	if err != nil {
		return err
	}
	return wgDev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", pubHex))
}

func upsertPeerInWG(wgDev wgDevice, peer PeerConfig) error {
	if wgDev == nil || peer.PublicKey == "" || peer.Address == "" {
		return nil
	}
	pubHex, err := b64ToHex(peer.PublicKey)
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
	addedOrUpdated := 0
	removed := 0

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

func startUserspaceWG(serverPrivateKey string, wgPort int) (*device.Device, error) {
	if err := ensureServerInterfaceAvailable(); err != nil {
		return nil, err
	}

	tunDev, err := tun.CreateTUN(wgIfaceName, proto.DefaultMTU)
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

	serverPrivHex, err := b64ToHex(serverPrivateKey)
	if err != nil {
		dev.Close()
		return nil, err
	}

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
		{"ip", "link", "set", "mtu", fmt.Sprintf("%d", proto.DefaultMTU), "dev", ifaceName},
		{"ip", "link", "set", ifaceName, "up"},
	} {
		out, err := runCmd(cmd[0], cmd[1:]...)
		if err != nil && !strings.Contains(out, "File exists") {
			return fmt.Errorf("%s: %s", strings.Join(cmd, " "), out)
		}
	}
	return nil
}
