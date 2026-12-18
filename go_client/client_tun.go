package main

import (
	"net"
	"os"
)

// packetTUNIO abstracts raw IPv4/IPv6 packet I/O (either an OS/VpnService TUN fd
// or a PacketConn used in loopback tests).
type packetTUNIO interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) (int, error)
	Close() error
}

type fdPacketTUN struct {
	file *os.File
}

func newFDPacketTUN(file *os.File) *fdPacketTUN {
	return &fdPacketTUN{file: file}
}

func (t *fdPacketTUN) ReadPacket(buf []byte) (int, error)  { return t.file.Read(buf) }
func (t *fdPacketTUN) WritePacket(pkt []byte) (int, error) { return t.file.Write(pkt) }
func (t *fdPacketTUN) Close() error                        { return t.file.Close() }

type relayPacketTUNAdapter struct {
	conn   net.PacketConn
	target *net.UDPAddr
}

func (a *relayPacketTUNAdapter) ReadPacket(buf []byte) (int, error) {
	n, addr, err := a.conn.ReadFrom(buf)
	if err != nil {
		return 0, err
	}
	if ua, ok := addr.(*net.UDPAddr); ok && a.target == nil {
		a.target = ua
	}
	return n, nil
}

func (a *relayPacketTUNAdapter) WritePacket(pkt []byte) (int, error) {
	if a.target == nil {
		return len(pkt), nil
	}
	return a.conn.WriteTo(pkt, a.target)
}

func (a *relayPacketTUNAdapter) Close() error { return a.conn.Close() }
