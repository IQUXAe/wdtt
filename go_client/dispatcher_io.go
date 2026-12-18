package main

import (
	"context"
	"log"
	"net"
	"net/netip"
	"time"

	"cake-net/proto"
)

func (d *Dispatcher) hasTUN() bool {
	return d.tunAttached.Load()
}

func (d *Dispatcher) currentTUN() packetTUNIO {
	d.tunMu.Lock()
	tun := d.tun
	d.tunMu.Unlock()
	return tun
}

func (d *Dispatcher) attachRuntimeTUN(tun packetTUNIO, localAddr, dnsServer string, mtu int) {
	if tun == nil || d.ctx.Err() != nil {
		return
	}
	d.tunMu.Lock()
	prev := d.tun
	d.tun = tun
	first := prev == nil
	d.tunAttached.Store(true)
	d.tunMu.Unlock()

	if prev != nil {
		_ = prev.Close()
		return
	}
	if first {
		d.initGVisorBridge(localAddr, dnsServer, mtu)
		d.wg.Add(2)
		go d.readLoop()
		go d.writeLoop()
	}
}

func (d *Dispatcher) initGVisorBridge(localAddr, dnsServer string, mtu int) {
	prefix, err := netip.ParsePrefix(localAddr)
	var addrs []netip.Addr
	if err == nil && prefix.Addr().IsValid() {
		addrs = []netip.Addr{prefix.Addr()}
	} else {
		addrs = []netip.Addr{netip.MustParseAddr("10.66.66.2")}
	}
	var dns []netip.Addr
	if dAddr, dErr := netip.ParseAddr(dnsServer); dErr == nil {
		dns = []netip.Addr{dAddr}
	}
	ep, err := newGVisorEndpoint(addrs, uint32(mtu), dns, d.handleGVisorTCP, nil)
	if err != nil {
		log.Printf("[NETSTACK] L4 TCP bridge disabled: %v", err)
		return
	}
	d.gvisor = ep
	d.wg.Add(1)
	go d.pumpGVisorOutbound()
}

func (d *Dispatcher) readLoop() {
	defer d.wg.Done()
	for d.ctx.Err() == nil {
		tun := d.currentTUN()
		if tun == nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		pkt := proto.GetPacketBuf(proto.DefaultPacketBufSize)
		n, err := tun.ReadPacket(pkt)
		if err != nil {
			proto.PutPacketBuf(pkt)
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n <= 0 {
			proto.PutPacketBuf(pkt)
			continue
		}
		if d.stats != nil {
			d.stats.TotalBytesUp.Add(int64(n))
		}
		d.dispatchPacket(pkt[:n])
	}
}

func (d *Dispatcher) writeLoop() {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case pkt := <-d.ReturnCh:
			d.downlinkOrder.Observe(pkt)
			if tun := d.currentTUN(); tun != nil {
				if _, err := tun.WritePacket(pkt); err != nil && d.ctx.Err() != nil {
					proto.PutPacketBuf(pkt)
					return
				}
			}
			if d.stats != nil {
				d.stats.TotalBytesDown.Add(int64(len(pkt)))
			}
			proto.PutPacketBuf(pkt)
		}
	}
}

func (d *Dispatcher) pumpGVisorOutbound() {
	defer d.wg.Done()
	for d.ctx.Err() == nil {
		pkt := proto.GetPacketBuf(proto.DefaultPacketBufSize)
		n, ok := d.gvisor.ReadPacketContext(d.ctx, pkt)
		if !ok {
			proto.PutPacketBuf(pkt)
			return
		}
		if n <= 0 {
			proto.PutPacketBuf(pkt)
			continue
		}
		select {
		case d.ReturnCh <- pkt[:n]:
		case <-d.ctx.Done():
			proto.PutPacketBuf(pkt)
			return
		}
	}
}

func (d *Dispatcher) handleGVisorTCP(localConn net.Conn, target netip.AddrPort) {
	defer localConn.Close()
	if d.streams == nil {
		return
	}
	remoteConn, err := d.streams.dialTCP(d.ctx, target)
	if err != nil {
		return
	}
	defer remoteConn.Close()
	stop := context.AfterFunc(d.ctx, func() { _ = remoteConn.Close() })
	defer stop()
	_ = relayBidirectional(localConn, remoteConn)
}
