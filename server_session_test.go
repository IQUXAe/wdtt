package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"cake-net/proto"
)

type mockTUN struct {
	rx chan []byte
	tx chan []byte
}

func newMockTUN() *mockTUN {
	return &mockTUN{rx: make(chan []byte, 32), tx: make(chan []byte, 32)}
}

func (m *mockTUN) ReadPacket(buf []byte) (int, error) {
	pkt, ok := <-m.rx
	if !ok {
		return 0, io.EOF
	}
	return copy(buf, pkt), nil
}

func (m *mockTUN) WritePacket(pkt []byte) error {
	m.tx <- append([]byte(nil), pkt...)
	return nil
}

func (m *mockTUN) Close() error {
	close(m.rx)
	return nil
}

func buildTestIPv4Packet(srcIP, dstIP [4]byte, tcp bool, srcPort, dstPort uint16, flags byte) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = 17
	if tcp {
		pkt[9] = 6
	}
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[33] = flags
	return pkt
}

func TestHandleConnHandshakeL3AndL4Echo(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	cliConn, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	obfsStr, _ := proto.GenerateObfsKey()
	obfsKey, _ := proto.ParseObfsKey(obfsStr)
	srvPriv, srvPub, _ := proto.GenerateRawX25519KeyPair()
	cliPriv, cliPub, _ := proto.GenerateRawX25519KeyPair()
	cliEphPriv, cliEphPub, _ := proto.GenerateRawX25519KeyPair()

	peers := newPeerRegistry(&ServerConfig{
		Peers: []PeerConfig{{Name: "p1", PublicKey: base64.StdEncoding.EncodeToString(cliPub[:]), Address: "10.66.66.2/32"}},
	})
	tun := newMockTUN()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go readTUNLoop(ctx, tun)

	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConn(ctx, srvConn, cliConn.LocalAddr(), tun, peers, srvPriv[:], obfsKey)
	}()

	const sid = "cake_session_0123456789"
	hello, err := proto.FormatClientHello(sid, 1, 1, cliPriv[:], srvPub[:], cliEphPub[:], proto.PreferredCipherCaps())
	if err != nil {
		t.Fatal(err)
	}
	ctrlCfg := proto.NewControlConfig()
	wireHello, err := proto.SealControl(nil, obfsKey, hello, ctrlCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cliConn.Write(wireHello); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 2048)
	_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := cliConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := proto.OpenControl(obfsKey, buf[:n], make([]byte, 2048))
	if err != nil {
		t.Fatal(err)
	}
	suite, sEphPub, ok := proto.ParseServerHelloOK(reply)
	if !ok {
		t.Fatal("ParseServerHelloOK failed")
	}
	keys, err := proto.DeriveClientSession(suite, cliPriv[:], cliEphPriv[:], srvPub[:], sEphPub, obfsKey, sid)
	if err != nil {
		t.Fatal(err)
	}
	wc, err := proto.NewWorkerCipher(keys, 1, true)
	if err != nil {
		t.Fatal(err)
	}

	// Uplink L3 packet -> written to TUN.
	ipUp := buildTestIPv4Packet([4]byte{10, 66, 66, 2}, [4]byte{1, 1, 1, 1}, true, 50001, 443, 0x10)
	frameUp := proto.AppendFrame(nil, proto.FrameL3IP, proto.ComputeFlowID(ipUp), ipUp, false)
	sealedUp, _ := proto.SealDataInto(nil, 0, wc, frameUp)
	if _, err := cliConn.Write(sealedUp); err != nil {
		t.Fatal(err)
	}
	select {
	case gotTUN := <-tun.tx:
		if !bytes.Equal(gotTUN, ipUp) {
			t.Fatalf("TUN got %x, want %x", gotTUN, ipUp)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for L3 packet on mock TUN")
	}

	// Downlink L3 packet via TUN -> received by client.
	ipDown := buildTestIPv4Packet([4]byte{1, 1, 1, 1}, [4]byte{10, 66, 66, 2}, true, 443, 50001, 0x18)
	tun.rx <- ipDown

	// Also open L4 TCP stream to local echo server.
	ap := netip.MustParseAddrPort(echoLn.Addr().String())
	var l4Buf []byte
	l4Buf = proto.AppendFrame(l4Buf, proto.FrameL4Open, 99, proto.EncodeL4Open(nil, 6, ap), true)
	var seqPayload [12]byte
	copy(seqPayload[4:], "cake-l4!")
	l4Buf = proto.AppendFrame(l4Buf, proto.FrameL4Data, 99, seqPayload[:], true)
	sealedL4, _ := proto.SealDataInto(nil, 0, wc, l4Buf)
	_, _ = cliConn.Write(sealedL4)

	var gotL3Down, gotL4Echo bool
	deadline := time.Now().Add(2 * time.Second)
	plainDst := make([]byte, 2048)
	for !(gotL3Down && gotL4Echo) && time.Now().Before(deadline) {
		_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
		rn, rErr := cliConn.Read(buf)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if proto.IsControlPacket(buf[:rn]) {
			continue
		}
		plain, _, oErr := proto.OpenDataPacket(wc, buf[:rn], plainDst)
		if oErr != nil {
			continue
		}
		_ = proto.ForEachFrame(plain, func(ft uint8, flowID uint32, payload []byte) error {
			if ft == proto.FrameL3IP && bytes.Equal(payload, ipDown) {
				gotL3Down = true
			}
			if ft == proto.FrameL4Data && flowID == 99 && len(payload) > 4 && string(payload[4:]) == "cake-l4!" {
				gotL4Echo = true
			}
			return nil
		})
	}
	if !gotL3Down || !gotL4Echo {
		t.Fatalf("missing expected frames: l3=%v l4=%v", gotL3Down, gotL4Echo)
	}
	cancel()
	<-done
}
