package proto

import "sync"

const (
	// DefaultPacketBufSize is the pooled datagram buffer capacity for tunnel I/O.
	DefaultPacketBufSize = 2048
	// MaxPoolPacketBufSize caps returned buffers to prevent retaining jumbo slices.
	MaxPoolPacketBufSize = 8192
)

var packetBufPool = sync.Pool{
	New: func() any {
		return make([]byte, DefaultPacketBufSize)
	},
}

// GetPacketBuf returns a pooled byte slice of length size.
func GetPacketBuf(size int) []byte {
	b := packetBufPool.Get().([]byte)
	if cap(b) < size {
		return make([]byte, size)
	}
	return b[:size]
}

// PutPacketBuf returns a buffer to the shared pool if its capacity is within bounds.
func PutPacketBuf(b []byte) {
	if b == nil || cap(b) < DefaultPacketBufSize || cap(b) > MaxPoolPacketBufSize {
		return
	}
	packetBufPool.Put(b[:cap(b)])
}
