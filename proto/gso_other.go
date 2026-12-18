//go:build !linux

package proto

import (
	"net"
	"sync/atomic"

	"golang.org/x/net/ipv4"
)

const (
	MaxUDPGSOBytes       = 60 * 1024
	UDPGROOOBSize        = 64
	UDPGROReceiveBufSize = 8192
)

func EnableUDPGRO(_ *net.UDPConn) bool                   { return false }
func ParseUDPGROSize(_ []byte) int                        { return 0 }
func DispatchUDPGROPayload(p, _ []byte, emit func([]byte)) { emit(p) }

func SendBatchWithGSO(
	_ *net.UDPConn,
	msgs []ipv4.Message,
	_, _ []byte,
	_ *atomic.Bool,
	fallback func([]ipv4.Message) error,
) error {
	return fallback(msgs)
}
