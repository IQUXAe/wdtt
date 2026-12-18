//go:build linux

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"cake-net/proto"
	"golang.org/x/sys/unix"
)

type tunDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	Close() error
}

type linuxTUN struct {
	file *os.File
	name string
}

func (t *linuxTUN) ReadPacket(buf []byte) (int, error) {
	return t.file.Read(buf)
}

func (t *linuxTUN) WritePacket(pkt []byte) error {
	_, err := t.file.Write(pkt)
	return err
}

func (t *linuxTUN) Close() error {
	if t == nil || t.file == nil {
		return nil
	}
	return t.file.Close()
}

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

type ifreqFlags struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	pad   [22]byte
}

func openCakeTUN(mtu int, configDir string) (tunDevice, error) {
	if err := ensureServerInterfaceAvailable(); err != nil {
		return nil, err
	}
	if mtu < proto.MinMTU || mtu > proto.MaxMTU {
		mtu = defaultMTU
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var req ifreqFlags
	copy(req.name[:], cakeIfaceName)
	req.flags = unix.IFF_TUN | unix.IFF_NO_PI
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", cakeIfaceName, syscall.Errno(errno))
	}
	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	tun := &linuxTUN{file: file, name: cakeIfaceName}
	if err := configureInterface(cakeIfaceName, mtu); err != nil {
		_ = tun.Close()
		return nil, err
	}
	if err := setupFullConeNAT(cakeIfaceName); err != nil {
		_ = tun.Close()
		return nil, err
	}
	log.Printf("[TUN] Интерфейс %s поднят (MTU=%d, прямой режим без WG)", cakeIfaceName, mtu)
	_ = configDir
	return tun, nil
}

func configureInterface(ifaceName string, mtu int) error {
	for _, cmd := range [][]string{
		{"ip", "addr", "add", cakeServerCIDR, "dev", ifaceName},
		{"ip", "link", "set", "mtu", fmt.Sprintf("%d", mtu), "dev", ifaceName},
		{"ip", "link", "set", ifaceName, "up"},
	} {
		out, err := runCmd(cmd[0], cmd[1:]...)
		if err != nil && !strings.Contains(out, "File exists") {
			return fmt.Errorf("%s: %s", strings.Join(cmd, " "), out)
		}
	}
	if iface, err := net.InterfaceByName(ifaceName); err != nil || iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("интерфейс %s не активен", ifaceName)
	}
	return nil
}
