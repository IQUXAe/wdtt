package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"wdtt.local/proto"
)

func TestParseConfigResponseWorkerPolicyLimit(t *testing.T) {
	config, err := parseConfigResponse("POLICY:max_workers=12")
	if config != "" {
		t.Fatalf("expected no config, got %q", config)
	}
	maxWorkers, limited := workerPolicyLimit(err)
	if !limited || maxWorkers != 12 {
		t.Fatalf("expected worker policy limit 12, got limit=%d error=%v", maxWorkers, err)
	}
}

func TestParseConfigResponseRejectsMalformedWorkerPolicy(t *testing.T) {
	_, err := parseConfigResponse("POLICY:max_workers=none")
	if err == nil || !strings.Contains(err.Error(), "некорректная политика") {
		t.Fatalf("expected malformed policy error, got %v", err)
	}
}

func TestParseConfigResponseKeepsRegularConfig(t *testing.T) {
	const config = "[Interface]\nAddress=10.0.0.2/32"
	parsed, err := parseConfigResponse(config)
	if err != nil || parsed != config {
		t.Fatalf("regular config changed: parsed=%q error=%v", parsed, err)
	}
}

func TestWorkerPolicyRetriesOnlyWhenTheRequestedProfileFits(t *testing.T) {
	if !shouldRetryWorkerPolicy(12, 9) {
		t.Fatal("a nine-worker profile must recover after transient old sessions release")
	}
	if shouldRetryWorkerPolicy(12, 18) {
		t.Fatal("a profile above the server policy must not retry rejected workers forever")
	}
}

func TestRequestConfigIncludesTransportSessionCompatibly(t *testing.T) {
	key, err := proto.DeriveWrapKey("secret")
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	payload := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		plain := make([]byte, 4096)
		n, remote, err := serverConn.ReadFrom(buf)
		if err != nil {
			payload <- "read-error"
			return
		}
		m, openErr := proto.OpenControl(key, buf[:n], plain)
		if openErr != nil {
			payload <- "open-error"
			return
		}
		payload <- string(plain[:m])
		reply, _ := proto.SealControl(nil, key, []byte("NOCONF"), proto.NewObfsConfig(), proto.NewObfsState())
		_, _ = serverConn.WriteTo(reply, remote)
	}()

	config, err := RequestConfig(
		context.Background(),
		clientConn,
		serverConn.LocalAddr(),
		key,
		proto.NewObfsConfig(),
		proto.NewObfsState(),
		"9000",
		"android-device",
		"secret",
		`{"name":"Phone"}`,
		"transport-session-0001",
	)
	if err != nil || config != "" {
		t.Fatalf("request failed: config=%q error=%v", config, err)
	}
	if got := <-payload; got != `GETCONF:9000|android-device|secret|{"name":"Phone"}|transport-session-0001` {
		t.Fatalf("unexpected request payload: %q", got)
	}
}

func TestRequestConfigStopsWaitingWhenTransportIsCancelled(t *testing.T) {
	key, err := proto.DeriveWrapKey("secret")
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	received := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 4096)
		if _, _, err := serverConn.ReadFrom(buf); err == nil {
			close(received)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	requestDone := make(chan error, 1)
	go func() {
		_, err := RequestConfig(
			ctx,
			clientConn,
			serverConn.LocalAddr(),
			key,
			proto.NewObfsConfig(),
			proto.NewObfsState(),
			"9000",
			"android-device",
			"secret",
			"",
			"transport-session-0001",
		)
		requestDone <- err
	}()

	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("server did not receive GETCONF")
	}
	cancel()

	select {
	case err := <-requestDone:
		if err == nil {
			t.Fatal("cancelled GETCONF unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled GETCONF kept waiting")
	}
}

func TestTransportSessionNormalization(t *testing.T) {
	generated := newTransportSession()
	if normalizeTransportSession(generated) != generated {
		t.Fatalf("generated transport session is invalid: %q", generated)
	}
	if normalizeTransportSession("too-short") != "" {
		t.Fatal("accepted too-short transport session")
	}
	if normalizeTransportSession("bad|transport-session-0001") != "" {
		t.Fatal("accepted delimiter in transport session")
	}
}
