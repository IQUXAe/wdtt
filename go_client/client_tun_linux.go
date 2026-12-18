//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	linuxTunClonePath = "/dev/net/tun"
	linuxIfNameSize   = 16
)

type linuxIfReq struct {
	Name  [linuxIfNameSize]byte
	Flags uint16
	_     [22]byte
}

func listenTUNIPC(ctx context.Context, socketPath string) (*net.UnixListener, error) {
	_ = os.Remove(socketPath)
	laddr, err := net.ResolveUnixAddr("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("resolve -tun-ipc %q: %w", socketPath, err)
	}
	ln, err := net.ListenUnix("unix", laddr)
	if err != nil {
		return nil, fmt.Errorf("listen -tun-ipc %q: %w", socketPath, err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = os.Remove(socketPath)
	}()
	return ln, nil
}

func acceptTUNFDLoop(ctx context.Context, ln *net.UnixListener, onFD func(*os.File)) error {
	for ctx.Err() == nil {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept -tun-ipc: %w", err)
		}
		file, recvErr := readSingleIPCFile(conn)
		_ = conn.Close()
		if recvErr == nil && file != nil {
			onFD(file)
		}
	}
	return nil
}

func readSingleIPCFile(conn *net.UnixConn) (*os.File, error) {
	buf := make([]byte, 16)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, err
	}
	scms, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(scms) == 0 {
		return nil, fmt.Errorf("parse tun scm: %w", err)
	}
	fds, err := unix.ParseUnixRights(&scms[0])
	if err != nil || len(fds) == 0 {
		return nil, fmt.Errorf("parse tun fd rights: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "cake-tun"), nil
}

func openLinuxClientTUN(ifName string, mtu int) (packetTUNIO, string, error) {
	if strings.TrimSpace(ifName) == "" {
		ifName = "cake-cli0"
	}
	fd, err := syscall.Open(linuxTunClonePath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open %s: %w", linuxTunClonePath, err)
	}
	var req linuxIfReq
	copy(req.Name[:], ifName)
	req.Flags = unix.IFF_TUN | unix.IFF_NO_PI
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, "", fmt.Errorf("TUNSETIFF %s: %w", ifName, errno)
	}
	_ = mtu
	actual := strings.TrimRight(string(req.Name[:]), "\x00")
	return newFDPacketTUN(os.NewFile(uintptr(fd), actual)), actual, nil
}
