package proto

import (
	"errors"
	"net"
	"runtime"

	"golang.org/x/net/ipv4"
)

type BatchPacketWriter interface {
	WriteBatch([]ipv4.Message, int) (int, error)
}

// NewIPv4BatchConn returns an ipv4.PacketConn wrapper for batch UDP syscalls on
// Linux and Android IPv4 sockets, or nil on unsupported platforms or families.
func NewIPv4BatchConn(conn net.PacketConn) *ipv4.PacketConn {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return nil
	}
	uc, ok := conn.(*net.UDPConn)
	if !ok || uc == nil {
		return nil
	}
	la, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok || la.IP == nil || la.IP.To4() == nil {
		return nil
	}
	return ipv4.NewPacketConn(uc)
}

// WriteIPv4Batch flushes all messages via sendmmsg/WriteBatch, retrying partial
// batch writes and reporting invalid kernel return counts cleanly.
func WriteIPv4Batch(
	batch BatchPacketWriter,
	messages []ipv4.Message,
) (calls int, sent int, partial int, err error) {
	for sent < len(messages) {
		remaining := len(messages) - sent
		calls++
		n, writeErr := batch.WriteBatch(messages[sent:], 0)
		if n < 0 || n > remaining {
			n = 0
			writeErr = errors.New("udp: invalid WriteBatch result")
		}
		if n > 0 {
			sent += n
		}
		if n < remaining {
			partial++
		}
		if writeErr != nil {
			return calls, sent, partial, writeErr
		}
		if n == 0 {
			return calls, sent, partial, nil
		}
	}
	return calls, sent, partial, nil
}
