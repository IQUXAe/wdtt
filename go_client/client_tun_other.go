//go:build !linux

package main

import (
	"context"
	"fmt"
	"net"
	"os"
)

func listenTUNIPC(_ context.Context, _ string) (*net.UnixListener, error) {
	return nil, fmt.Errorf("-tun-ipc поддерживается только на Linux/Android")
}

func acceptTUNFDLoop(_ context.Context, _ *net.UnixListener, _ func(*os.File)) error {
	return fmt.Errorf("-tun-ipc поддерживается только на Linux/Android")
}

func openLinuxClientTUN(_ string, _ int) (packetTUNIO, string, error) {
	return nil, "", fmt.Errorf("TUN-интерфейс поддерживается только на Linux/Android")
}
