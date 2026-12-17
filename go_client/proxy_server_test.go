package main

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestValidateProxyListenAddressesAllowsExactLoopbackAndLAN(t *testing.T) {
	addresses, policies, err := validateProxyListenAddresses(
		[]string{"127.0.0.1:1080", "192.168.50.1:1080"},
		"192.168.50.0/24",
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(addresses) != 2 || len(policies) != 2 {
		t.Fatalf("addresses=%v policies=%v", addresses, policies)
	}
	if !policies[0].listenIP.IsLoopback() || !policies[1].allowedPrefix.IsValid() {
		t.Fatalf("unexpected policies: %#v", policies)
	}
}

func TestValidateProxyListenAddressesRejectsUnsafeCombinations(t *testing.T) {
	for name, testCase := range map[string]struct {
		addresses []string
		cidr      string
		auth      bool
	}{
		"duplicate": {
			[]string{"127.0.0.1:1080", "127.0.0.1:1080"}, "", false,
		},
		"wildcard": {
			[]string{"0.0.0.0:1080"}, "192.168.50.0/24", true,
		},
		"LAN without auth": {
			[]string{"127.0.0.1:1080", "192.168.50.1:1080"}, "192.168.50.0/24", false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := validateProxyListenAddresses(
				testCase.addresses,
				testCase.cidr,
				testCase.auth,
			); err == nil {
				t.Fatal("unsafe listener combination accepted")
			}
		})
	}
}

func TestUnifiedProxyReportsFirstListenerPortInUse(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	err = runUnifiedProxyServer(
		context.Background(),
		"auto",
		[]string{occupied.Addr().String()},
		systemSocksDialer{},
		false,
		"",
		"",
		true,
		"",
		nil,
	)
	address, portInUse := proxyPortInUseAddress(err)
	if !portInUse || address != occupied.Addr().String() {
		t.Fatalf("port conflict = %q, %t; error=%v", address, portInUse, err)
	}
}

func TestUnifiedProxyClosesFirstListenerWhenSecondPortIsInUse(t *testing.T) {
	portSource, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(portSource.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = portSource.Close()

	firstAddress := net.JoinHostPort("127.0.0.1", port)
	secondAddress := net.JoinHostPort("127.0.0.2", port)
	occupiedSecond, err := net.Listen("tcp4", secondAddress)
	if err != nil {
		t.Skipf("second loopback address is unavailable: %v", err)
	}
	defer occupiedSecond.Close()

	err = runUnifiedProxyServer(
		context.Background(),
		"socks5",
		[]string{firstAddress, secondAddress},
		systemSocksDialer{},
		false,
		"",
		"",
		true,
		"",
		nil,
	)
	address, portInUse := proxyPortInUseAddress(err)
	if !portInUse || address != secondAddress {
		t.Fatalf("second conflict = %q, %t; error=%v", address, portInUse, err)
	}

	reopenedFirst, err := net.Listen("tcp4", firstAddress)
	if err != nil {
		t.Fatalf("first listener remained open after transactional failure: %v", err)
	}
	_ = reopenedFirst.Close()
}

func TestUnifiedProxyReadyForEveryMode(t *testing.T) {
	for _, mode := range []string{"socks5", "http", "auto"} {
		t.Run(mode, func(t *testing.T) {
			reserved, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listenAddress := reserved.Addr().String()
			_ = reserved.Close()
			ctx, cancel := context.WithCancel(context.Background())
			ready := make(chan []string, 1)
			done := make(chan error, 1)
			go func() {
				done <- runUnifiedProxyServer(
					ctx,
					mode,
					[]string{listenAddress},
					systemSocksDialer{},
					false,
					"",
					"",
					true,
					"",
					func(addresses []string) { ready <- addresses },
				)
			}()
			select {
			case addresses := <-ready:
				if len(addresses) != 1 || addresses[0] != listenAddress {
					t.Fatalf("ready addresses=%v", addresses)
				}
			case err := <-done:
				t.Fatalf("proxy failed before ready: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("proxy did not become ready")
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("proxy did not stop")
			}
		})
	}
}

func TestAutoProxyDetectsSOCKSAndHTTPWithoutWaitingForMoreData(t *testing.T) {
	for name, greeting := range map[string][]byte{
		"SOCKS5": {socksVersion5},
		"HTTP":   []byte("CONNECT example.test:443 HTTP/1.1\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			client, proxy := net.Pipe()
			defer client.Close()
			defer proxy.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- serveUnifiedProxyClient(
					ctx, "auto", proxy, proxyAccessPolicy{}, systemSocksDialer{},
					false, "", "", true,
				)
			}()
			if _, err := client.Write(greeting); err != nil {
				t.Fatal(err)
			}
			_ = client.Close()
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("auto protocol selection waited beyond its handshake")
			}
		})
	}
}

func TestAutoProxyRejectsUnknownGreeting(t *testing.T) {
	client, proxy := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- serveUnifiedProxyClient(
			context.Background(), "auto", proxy, proxyAccessPolicy{}, systemSocksDialer{},
			false, "", "", true,
		)
	}()
	_, _ = client.Write([]byte{0x04})
	_ = client.Close()
	if err := <-done; err == nil {
		t.Fatal("unknown proxy protocol accepted")
	}
}
