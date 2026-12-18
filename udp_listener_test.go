package main

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"cake-net/proto"
)

func TestOpportunisticUDPListenerRoundTripAndFilter(t *testing.T) {
	listener, err := listenOpportunisticUDP(
		"udp4",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		opportunisticUDPListenConfig{
			Backlog:        8,
			AcceptFilter:   func(payload []byte) bool { return bytes.HasPrefix(payload, []byte("ok:")) },
			ReadBatchSize:  4,
			WriteBatchSize: 4,
			WriteQueueSize: 8,
		},
	)
	if err != nil {
		t.Fatalf("listenOpportunisticUDP: %v", err)
	}
	defer listener.Close()
	if listener.batchRead == nil {
		t.Fatal("Linux UDP listener did not enable batch read")
	}

	client, err := net.DialUDP("udp4", nil, listener.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer client.Close()

	accepted := make(chan net.PacketConn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, _, acceptError := listener.Accept()
		if acceptError != nil {
			acceptErr <- acceptError
			return
		}
		accepted <- conn
	}()

	if _, err = client.Write([]byte("reject")); err != nil {
		t.Fatalf("write rejected datagram: %v", err)
	}
	select {
	case err = <-acceptErr:
		t.Fatalf("Accept returned after rejected datagram: %v", err)
	case <-accepted:
		t.Fatal("Accept returned a connection for a rejected datagram")
	case <-time.After(30 * time.Millisecond):
	}

	request := []byte("ok:request")
	if _, err = client.Write(request); err != nil {
		t.Fatalf("write accepted datagram: %v", err)
	}

	var serverConn net.PacketConn
	select {
	case serverConn = <-accepted:
	case err = <-acceptErr:
		t.Fatalf("Accept: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Accept timed out")
	}
	defer serverConn.Close()

	if err = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buffer := make([]byte, 64)
	n, remote, err := serverConn.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if !bytes.Equal(buffer[:n], request) {
		t.Fatalf("server payload = %q, want %q", buffer[:n], request)
	}

	response := []byte("response")
	if n, err = serverConn.WriteTo(response, remote); err != nil || n != len(response) {
		t.Fatalf("server WriteTo = (%d, %v)", n, err)
	}
	if err = client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("client SetReadDeadline: %v", err)
	}
	n, err = client.Read(buffer)
	if err != nil {
		t.Fatalf("client Read: %v", err)
	}
	if !bytes.Equal(buffer[:n], response) {
		t.Fatalf("client payload = %q, want %q", buffer[:n], response)
	}
}

func TestOpportunisticUDPListenerKeepsAcceptedConnectionAfterClose(t *testing.T) {
	listener, err := listenOpportunisticUDP(
		"udp4",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		opportunisticUDPListenConfig{},
	)
	if err != nil {
		t.Fatalf("listenOpportunisticUDP: %v", err)
	}

	client, err := net.DialUDP("udp4", nil, listener.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer client.Close()
	if _, err = client.Write([]byte("hello")); err != nil {
		t.Fatalf("client Write: %v", err)
	}

	serverConn, remote, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if err = listener.Close(); err != nil {
		t.Fatalf("listener Close: %v", err)
	}
	if _, _, err = listener.Accept(); !errors.Is(err, errOpportunisticUDPListenerClosed) {
		t.Fatalf("Accept after Close error = %v", err)
	}

	response := []byte("still-alive")
	if n, writeErr := serverConn.WriteTo(response, remote); writeErr != nil || n != len(response) {
		t.Fatalf("server WriteTo after listener Close = (%d, %v)", n, writeErr)
	}
	if err = client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buffer := make([]byte, 64)
	n, err := client.Read(buffer)
	if err != nil {
		t.Fatalf("client Read: %v", err)
	}
	if !bytes.Equal(buffer[:n], response) {
		t.Fatalf("response = %q, want %q", buffer[:n], response)
	}
	if err = serverConn.Close(); err != nil {
		t.Fatalf("server connection Close: %v", err)
	}
}

func TestOpportunisticUDPListenerSupportsObfsControlAndDataRoundTrip(t *testing.T) {
	encodedKey, err := proto.GenerateObfsKey()
	if err != nil {
		t.Fatalf("GenerateObfsKey: %v", err)
	}
	key, err := proto.ParseObfsKey(encodedKey)
	if err != nil {
		t.Fatalf("ParseObfsKey: %v", err)
	}
	listener, err := listenWrapped(
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
	)
	if err != nil {
		t.Fatalf("listenWrapped: %v", err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, addr, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer conn.Close()
		if deadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
			serverDone <- deadlineErr
			return
		}
		buf := make([]byte, 2048)
		plain := make([]byte, 2048)
		cfg := proto.NewControlConfig()
		var keys proto.SessionKeys
		keys.Cipher = proto.CipherChaCha20Poly1305
		srvWC, _ := proto.NewWorkerCipher(keys, 1, false)

		n, _, readErr := conn.ReadFrom(buf)
		if readErr != nil {
			serverDone <- readErr
			return
		}
		ctrlPlain, openErr := proto.OpenControl(key, buf[:n], plain)
		if openErr != nil {
			serverDone <- openErr
			return
		}
		if !bytes.Equal(ctrlPlain, []byte("wrapped-ctrl-ping")) {
			serverDone <- errors.New("unexpected control request")
			return
		}
		replyCtrl, _ := proto.SealControl(nil, key, []byte("wrapped-ctrl-pong"), cfg)
		if _, writeErr := conn.WriteTo(replyCtrl, addr); writeErr != nil {
			serverDone <- writeErr
			return
		}

		n, _, readErr = conn.ReadFrom(buf)
		if readErr != nil {
			serverDone <- readErr
			return
		}
		dataPlain, _, openErr := proto.OpenDataPacket(srvWC, buf[:n], plain)
		if openErr != nil {
			serverDone <- openErr
			return
		}
		maskedPong, _ := proto.SealDataInto(nil, 0, srvWC, append([]byte("pong:"), dataPlain...))
		if _, writeErr := conn.WriteTo(maskedPong, addr); writeErr != nil {
			serverDone <- writeErr
			return
		}
		serverDone <- nil
	}()

	clientUDP, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatalf("client ListenUDP: %v", err)
	}
	defer clientUDP.Close()
	_ = clientUDP.SetDeadline(time.Now().Add(3 * time.Second))
	cfg := proto.NewControlConfig()
	var keys proto.SessionKeys
	keys.Cipher = proto.CipherChaCha20Poly1305
	cliWC, _ := proto.NewWorkerCipher(keys, 1, true)

	reqCtrl, _ := proto.SealControl(nil, key, []byte("wrapped-ctrl-ping"), cfg)
	if _, err = clientUDP.WriteTo(reqCtrl, listener.Addr()); err != nil {
		t.Fatalf("client ctrl WriteTo: %v", err)
	}
	buf := make([]byte, 2048)
	plain := make([]byte, 2048)
	n, _, err := clientUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ctrl ReadFrom: %v", err)
	}
	ctrlReply, err := proto.OpenControl(key, buf[:n], plain)
	if err != nil || !bytes.Equal(ctrlReply, []byte("wrapped-ctrl-pong")) {
		t.Fatalf("ctrl reply = %q, err=%v", ctrlReply, err)
	}

	dummy := make([]byte, 48)
	dummy[0] = 4
	reqData, _ := proto.SealDataInto(nil, 0, cliWC, dummy)
	if _, err = clientUDP.WriteTo(reqData, listener.Addr()); err != nil {
		t.Fatalf("client data WriteTo: %v", err)
	}
	n, _, err = clientUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client data ReadFrom: %v", err)
	}
	gotData, _, err := proto.OpenDataPacket(cliWC, buf[:n], plain)
	if err != nil || !bytes.Equal(gotData, append([]byte("pong:"), dummy...)) {
		t.Fatalf("data reply mismatch: err=%v, len=%d", err, len(gotData))
	}

	select {
	case err = <-serverDone:
		if err != nil {
			t.Fatalf("wrapped obfs server: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wrapped obfs server did not finish")
	}
}
