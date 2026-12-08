//go:build !windows

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"syscall"
)

func setupPlatformNetwork()                 { setupGlobalResolver() }
func preparePlatformNetwork() error         { return nil }
func platformStdinClosed(context.CancelFunc) {}
func externalDialer(value net.Dialer) *net.Dialer { return &value }
func externalListenUDP(ctx context.Context) (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
}
func externalHTTPProxy(req *http.Request) (*url.URL, error) { return http.ProxyFromEnvironment(req) }
func platformAddressInUse(err error) bool                   { return errors.Is(err, syscall.EADDRINUSE) }
