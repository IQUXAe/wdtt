package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func warpMasqueTLSConfig(cfg *warpMasqueConfig, sni string, protocol warpMasqueProtocol) (*tls.Config, error) {
	privateKey, err := cfg.privateKey()
	if err != nil {
		return nil, err
	}
	endpointKey, err := cfg.endpointPublicKey()
	if err != nil {
		return nil, err
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, &x509.Certificate{}, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, fmt.Errorf("клиентский сертификат WARP: %w", err)
	}
	nextProto := http3.NextProtoH3
	if protocol == warpMasqueHTTP2 {
		nextProto = "h2"
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certificateDER},
			PrivateKey:  privateKey,
		}},
		ServerName:         sni,
		NextProtos:         []string{nextProto},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // имя подменено; ниже обязательный pin ключа endpoint
	}
	tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("WARP endpoint не прислал сертификат")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		actual, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || !actual.Equal(endpointKey) {
			return errors.New("публичный ключ WARP endpoint не совпал с enrollment")
		}
		return nil
	}
	return tlsConfig, nil
}

type warpMasqueOuter struct {
	ipConn        *connectip.Conn
	cancel        context.CancelFunc
	udpConn       *net.UDPConn
	quicConn      *quic.Conn
	h3Transport   *http3.Transport
	h2Transport   *http2.Transport
	h2RawConnLock sync.Mutex
	h2RawConn     net.Conn
}

func (outer *warpMasqueOuter) close() {
	if outer == nil {
		return
	}
	if outer.ipConn != nil {
		_ = outer.ipConn.Close()
	}
	if outer.cancel != nil {
		outer.cancel()
	}
	if outer.h3Transport != nil {
		_ = outer.h3Transport.Close()
	}
	if outer.quicConn != nil {
		_ = outer.quicConn.CloseWithError(0, "WDTT shutdown")
	}
	if outer.udpConn != nil {
		_ = outer.udpConn.Close()
	}
	if outer.h2Transport != nil {
		outer.h2Transport.CloseIdleConnections()
	}
	outer.h2RawConnLock.Lock()
	if outer.h2RawConn != nil {
		_ = outer.h2RawConn.Close()
		outer.h2RawConn = nil
	}
	outer.h2RawConnLock.Unlock()
}

func connectWarpMasque(ctx context.Context, cfg *warpMasqueConfig, sni string, protocol warpMasqueProtocol) (*warpMasqueOuter, error) {
	tlsConfig, err := warpMasqueTLSConfig(cfg, sni, protocol)
	if err != nil {
		return nil, err
	}
	template := uritemplate.MustNew(warpConnectURI)
	headers := http.Header{"User-Agent": []string{""}}
	if protocol == warpMasqueHTTP2 {
		return connectWarpMasqueH2(ctx, cfg, tlsConfig, template, headers)
	}
	return connectWarpMasqueH3(ctx, cfg, tlsConfig, template, headers)
}

func connectWarpMasqueH2(ctx context.Context, cfg *warpMasqueConfig, tlsConfig *tls.Config, template *uritemplate.Template, headers http.Header) (*warpMasqueOuter, error) {
	endpoint := &net.TCPAddr{IP: net.ParseIP(cfg.EndpointH2V4), Port: 443}
	outer := &warpMasqueOuter{}
	transport := &http2.Transport{
		DialTLSContext: func(dialCtx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{Timeout: warpConnectTimeout, KeepAlive: 30 * time.Second}).DialContext(dialCtx, network, endpoint.String())
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(raw, tlsConfig.Clone())
			if err := tlsConn.HandshakeContext(dialCtx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			outer.h2RawConnLock.Lock()
			outer.h2RawConn = tlsConn
			outer.h2RawConnLock.Unlock()
			return tlsConn, nil
		},
	}
	outer.h2Transport = transport
	h2Headers := headers.Clone()
	h2Headers.Set("cf-connect-proto", "cf-connect-ip")
	h2Headers.Set("pq-enabled", "false")
	ipConn, _, err := connectip.DialH2(ctx, &http.Client{Transport: transport}, template, h2Headers)
	if err != nil {
		outer.close()
		return nil, fmt.Errorf("CONNECT-IP HTTP/2: %w", err)
	}
	outer.ipConn = ipConn
	return outer, nil
}

func connectWarpMasqueH3(ctx context.Context, cfg *warpMasqueConfig, tlsConfig *tls.Config, template *uritemplate.Template, headers http.Header) (*warpMasqueOuter, error) {
	endpoint := &net.UDPAddr{IP: net.ParseIP(cfg.EndpointV4), Port: 443}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	outer := &warpMasqueOuter{udpConn: udpConn}
	qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}
	quicConn, err := qtr.Dial(ctx, endpoint, tlsConfig, &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 20 * time.Second})
	if err != nil {
		outer.close()
		return nil, fmt.Errorf("QUIC WARP: %w", err)
	}
	outer.quicConn = quicConn
	h3Transport := &http3.Transport{EnableDatagrams: true, AdditionalSettings: map[uint64]uint64{0x276: 1}, DisableCompression: true}
	outer.h3Transport = h3Transport
	ipConn, _, err := connectip.Dial(ctx, h3Transport.NewClientConn(quicConn), template, "cf-connect-ip", headers, true)
	if err != nil {
		outer.close()
		return nil, fmt.Errorf("CONNECT-IP HTTP/3: %w", err)
	}
	outer.ipConn = ipConn
	return outer, nil
}

type warpMasqueTransport struct {
	protocol warpMasqueProtocol
	device   tun.Device
	network  *netstack.Net
	outer    *warpMasqueOuter
	done     chan struct{}
	close    sync.Once
}

func startWarpMasqueTransport(ctx context.Context, cfg *warpMasqueConfig, sni string, protocol warpMasqueProtocol) (*warpMasqueTransport, error) {
	localAddresses := make([]netip.Addr, 0, 2)
	v4, err := netip.ParseAddr(cfg.IPv4)
	if err != nil {
		return nil, err
	}
	localAddresses = append(localAddresses, v4)
	if v6, err := netip.ParseAddr(cfg.IPv6); err == nil && v6.Is6() {
		localAddresses = append(localAddresses, v6)
	}
	dnsServers := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}
	device, network, err := netstack.CreateNetTUN(localAddresses, dnsServers, warpMasqueMTU)
	if err != nil {
		return nil, fmt.Errorf("создание MASQUE netstack: %w", err)
	}
	connectCtx, cancel := context.WithCancel(ctx)
	timeout := time.AfterFunc(warpConnectTimeout, cancel)
	outer, err := connectWarpMasque(connectCtx, cfg, sni, protocol)
	timeout.Stop()
	if err != nil {
		cancel()
		_ = device.Close()
		return nil, err
	}
	outer.cancel = cancel
	transport := &warpMasqueTransport{
		protocol: protocol,
		device:   device,
		network:  network,
		outer:    outer,
		done:     make(chan struct{}),
	}
	transport.startPumps(ctx)
	return transport, nil
}

func (transport *warpMasqueTransport) alive() bool {
	select {
	case <-transport.done:
		return false
	default:
		return true
	}
}

func (transport *warpMasqueTransport) Close() {
	if transport == nil {
		return
	}
	transport.close.Do(func() {
		close(transport.done)
		if transport.outer != nil {
			transport.outer.close()
		}
		if transport.device != nil {
			_ = transport.device.Close()
		}
	})
}

func (transport *warpMasqueTransport) startPumps(ctx context.Context) {
	fail := func(err error) {
		if err != nil && ctx.Err() == nil && transport.alive() {
			logMasque("туннель %s потерян: %v", transport.protocol, err)
		}
		transport.Close()
	}
	go func() {
		buffer := make([]byte, warpMasqueMTU+warpPacketHeadroom)
		bufs := [][]byte{buffer[warpPacketHeadroom:]}
		sizes := []int{0}
		for {
			_, err := transport.device.Read(bufs, sizes, 0)
			if err != nil {
				fail(err)
				return
			}
			n := sizes[0]
			if n <= 0 {
				continue
			}
			icmp, err := transport.outer.ipConn.WritePacketBuffer(buffer, warpPacketHeadroom, n)
			if err != nil {
				fail(err)
				return
			}
			if len(icmp) > 0 {
				if _, err := transport.device.Write([][]byte{icmp}, 0); err != nil {
					fail(err)
					return
				}
			}
		}
	}()
	go func() {
		for {
			packet, err := transport.outer.ipConn.ReadPacketZeroCopy(true)
			if err != nil {
				fail(err)
				return
			}
			if _, err := transport.device.Write([][]byte{packet}, 0); err != nil {
				fail(err)
				return
			}
		}
	}()
	go func() {
		select {
		case <-ctx.Done():
			transport.Close()
		case <-transport.done:
		}
	}()
}

func (transport *warpMasqueTransport) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if transport == nil || !transport.alive() {
		return nil, net.ErrClosed
	}
	dialCtx, cancel := context.WithTimeout(ctx, warpInnerDialTimeout)
	defer cancel()
	return transport.network.DialContext(dialCtx, "tcp", target)
}
