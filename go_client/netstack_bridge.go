package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const gvisorNICID = tcpip.NICID(1)

type gVisorEndpoint struct {
	ep     *channel.Endpoint
	stack  *stack.Stack
	dialer *net.Resolver
	close  sync.Once
}

func newGVisorEndpoint(
	localAddrs []netip.Addr,
	mtu uint32,
	dnsServers []netip.Addr,
	onTCP func(net.Conn, netip.AddrPort),
	onUDP func(net.Conn, netip.AddrPort),
) (*gVisorEndpoint, error) {
	if mtu == 0 {
		mtu = 1360
	}
	ep := channel.New(512, mtu, "")
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})
	if err := s.CreateNIC(gvisorNICID, ep); err != nil {
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("create gVisor NIC: %v", err)
	}
	for _, addr := range localAddrs {
		if err := addGVisorAddr(s, addr); err != nil {
			ep.Close()
			s.Close()
			return nil, err
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: gvisorNICID},
		{Destination: header.IPv6EmptySubnet, NIC: gvisorNICID},
	})
	if onTCP != nil || onUDP != nil {
		_ = s.SetPromiscuousMode(gvisorNICID, true)
		_ = s.SetSpoofing(gvisorNICID, true)
	}
	if onTCP != nil {
		attachGVisorTCPForwarder(s, onTCP)
	}
	if onUDP != nil {
		attachGVisorUDPForwarder(s, onUDP)
	}
	g := &gVisorEndpoint{ep: ep, stack: s}
	g.dialer = newGVisorResolver(s, dnsServers)
	return g, nil
}

func addGVisorAddr(s *stack.Stack, addr netip.Addr) error {
	protoNum := ipv4.ProtocolNumber
	if addr.Is6() {
		protoNum = ipv6.ProtocolNumber
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          protoNum,
		AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix(),
	}
	if err := s.AddProtocolAddress(gvisorNICID, pa, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("add gVisor address %s: %v", addr, err)
	}
	return nil
}

func attachGVisorTCPForwarder(s *stack.Stack, onTCP func(net.Conn, netip.AddrPort)) {
	fwd := tcp.NewForwarder(s, 0, 1024, func(req *tcp.ForwarderRequest) {
		id := req.ID()
		addr, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			req.Complete(true)
			return
		}
		target := netip.AddrPortFrom(addr, id.LocalPort)
		var wq waiter.Queue
		ep, tcperr := req.CreateEndpoint(&wq)
		if tcperr != nil {
			req.Complete(true)
			return
		}
		req.Complete(false)
		ep.SocketOptions().SetDelayOption(true)
		conn := gonet.NewTCPConn(&wq, ep)
		go onTCP(conn, target)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
}

func attachGVisorUDPForwarder(s *stack.Stack, onUDP func(net.Conn, netip.AddrPort)) {
	fwd := udp.NewForwarder(s, func(req *udp.ForwarderRequest) {
		id := req.ID()
		addr, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			return
		}
		target := netip.AddrPortFrom(addr, id.LocalPort)
		var wq waiter.Queue
		ep, udperr := req.CreateEndpoint(&wq)
		if udperr != nil {
			return
		}
		conn := gonet.NewUDPConn(&wq, ep)
		go onUDP(conn, target)
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, fwd.HandlePacket)
}

func newGVisorResolver(s *stack.Stack, dnsServers []netip.Addr) *net.Resolver {
	if len(dnsServers) == 0 {
		return nil
	}
	dnsTarget := net.JoinHostPort(dnsServers[0].String(), "53")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			addr, port, err := parseFullAddress(dnsTarget)
			if err != nil {
				return nil, err
			}
			_ = port
			return gonet.DialUDP(s, nil, &addr, ipv4.ProtocolNumber)
		},
	}
}

func parseFullAddress(address string) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return tcpip.FullAddress{}, 0, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return tcpip.FullAddress{}, 0, err
	}
	p, err := strconv.Atoi(portText)
	if err != nil || p < 1 || p > 65535 {
		return tcpip.FullAddress{}, 0, fmt.Errorf("invalid port %q", portText)
	}
	protoNum := ipv4.ProtocolNumber
	if ip.Is6() {
		protoNum = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  gvisorNICID,
		Addr: tcpip.AddrFromSlice(ip.AsSlice()),
		Port: uint16(p),
	}, protoNum, nil
}

func (g *gVisorEndpoint) InjectIPPacket(pkt []byte) {
	if len(pkt) < 20 {
		return
	}
	var protoNum tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		protoNum = ipv4.ProtocolNumber
	case 6:
		protoNum = ipv6.ProtocolNumber
	default:
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	g.ep.InjectInbound(protoNum, pb)
	pb.DecRef()
}

func (g *gVisorEndpoint) ReadPacketContext(ctx context.Context, dst []byte) (int, bool) {
	pkt := g.ep.ReadContext(ctx)
	if pkt == nil {
		return 0, false
	}
	view := pkt.ToView()
	pkt.DecRef()
	n := copy(dst, view.AsSlice())
	view.Release()
	return n, true
}

func (g *gVisorEndpoint) DialTCPContext(ctx context.Context, target string) (net.Conn, error) {
	fa, protoNum, err := parseFullAddress(target)
	if err != nil {
		return nil, err
	}
	return gonet.DialContextTCP(ctx, g.stack, fa, protoNum)
}

func (g *gVisorEndpoint) Close() {
	g.close.Do(func() {
		g.ep.Close()
		g.stack.Close()
		g.stack.Wait()
	})
}
