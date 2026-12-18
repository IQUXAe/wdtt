package proto

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	FrameL3IP      uint8 = 0x01
	FrameL4Open    uint8 = 0x02
	FrameL4Data    uint8 = 0x03
	FrameL4Window  uint8 = 0x04
	FrameL4Close   uint8 = 0x05
	FrameTelemetry uint8 = 0x06
	FramePing      uint8 = 0x07
	FrameL4UDP     uint8 = 0x08
	FramePong      uint8 = 0x09

	FrameHeaderLen = 6

	flagBatch uint8 = 0x01

	SmallCriticalPacketMaxLen = 128
)

// AppendFrame appends a typed Cake frame into dst, supporting single-frame
// fast path (no extra length field) or batched coalescing.
func AppendFrame(dst []byte, frameType uint8, flowID uint32, payload []byte, batched bool) []byte {
	flags := uint8(0)
	if batched {
		flags |= flagBatch
	}
	offset := len(dst)
	if batched {
		dst = append(dst, make([]byte, FrameHeaderLen+2+len(payload))...)
		dst[offset] = frameType
		dst[offset+1] = flags
		binary.BigEndian.PutUint32(dst[offset+2:offset+6], flowID)
		binary.BigEndian.PutUint16(dst[offset+6:offset+8], uint16(len(payload)))
		copy(dst[offset+8:], payload)
		return dst
	}
	dst = append(dst, make([]byte, FrameHeaderLen+len(payload))...)
	dst[offset] = frameType
	dst[offset+1] = flags
	binary.BigEndian.PutUint32(dst[offset+2:offset+6], flowID)
	copy(dst[offset+6:], payload)
	return dst
}

// ForEachFrame iterates all frames inside a decrypted Cake payload without heap allocations.
func ForEachFrame(plain []byte, fn func(frameType uint8, flowID uint32, payload []byte) error) error {
	for len(plain) > 0 {
		if len(plain) < FrameHeaderLen {
			return errors.New("cake: truncated frame header")
		}
		frameType := plain[0]
		flags := plain[1]
		flowID := binary.BigEndian.Uint32(plain[2:6])
		if flags&flagBatch == 0 {
			return fn(frameType, flowID, plain[FrameHeaderLen:])
		}
		if len(plain) < FrameHeaderLen+2 {
			return errors.New("cake: truncated batch frame length")
		}
		n := int(binary.BigEndian.Uint16(plain[6:8]))
		end := FrameHeaderLen + 2 + n
		if end > len(plain) {
			return errors.New("cake: frame length exceeds packet")
		}
		if err := fn(frameType, flowID, plain[8:end]); err != nil {
			return err
		}
		plain = plain[end:]
	}
	return nil
}

// ComputeFlowID hashes the 5-tuple of an IPv4 or IPv6 packet for symmetric multipath pinning.
func ComputeFlowID(ipPacket []byte) uint32 {
	if len(ipPacket) < 20 {
		return 1
	}
	h := uint32(2166136261)
	mix := func(b []byte) {
		for _, v := range b {
			h ^= uint32(v)
			h *= 16777619
		}
	}
	version := ipPacket[0] >> 4
	switch version {
	case 4:
		ihl := int(ipPacket[0]&0x0F) * 4
		if ihl < 20 || len(ipPacket) < ihl {
			return 1
		}
		proto := ipPacket[9]
		mix([]byte{4, proto})
		mix(ipPacket[12:20]) // src + dst IPv4
		if (proto == 6 || proto == 17) && len(ipPacket) >= ihl+4 {
			mix(ipPacket[ihl : ihl+4]) // src + dst ports
		}
	case 6:
		if len(ipPacket) < 40 {
			return 1
		}
		next := ipPacket[6]
		mix([]byte{6, next})
		mix(ipPacket[8:40]) // src + dst IPv6
		if (next == 6 || next == 17) && len(ipPacket) >= 44 {
			mix(ipPacket[40:44])
		}
	default:
		mix(ipPacket[:min(len(ipPacket), 20)])
	}
	if h == 0 {
		return 1
	}
	return h
}

// IsSmallCriticalPacket reports whether an IP packet should be duplicated across
// the primary and backup fast workers (TCP SYN/SYN-ACK, DNS, tiny game/voice datagrams).
func IsSmallCriticalPacket(ipPacket []byte) bool {
	if len(ipPacket) < 20 || len(ipPacket) > SmallCriticalPacketMaxLen {
		return false
	}
	if ipPacket[0]>>4 != 4 {
		return false
	}
	ihl := int(ipPacket[0]&0x0F) * 4
	if ihl < 20 || len(ipPacket) < ihl {
		return false
	}
	switch ipPacket[9] {
	case 17: // UDP: DNS or tiny real-time packet
		if len(ipPacket) < ihl+8 {
			return false
		}
		srcPort := binary.BigEndian.Uint16(ipPacket[ihl : ihl+2])
		dstPort := binary.BigEndian.Uint16(ipPacket[ihl+2 : ihl+4])
		return srcPort == 53 || dstPort == 53 || len(ipPacket) <= 96
	case 6: // TCP SYN / SYN-ACK
		if len(ipPacket) < ihl+14 {
			return false
		}
		flags := ipPacket[ihl+13]
		return flags&0x02 != 0
	default:
		return false
	}
}

// EncodeL4Open encodes destination protocol, port, and IP for stream/UDP forwarding.
func EncodeL4Open(dst []byte, netProto uint8, addrPort netip.AddrPort) []byte {
	addrBytes := addrPort.Addr().AsSlice()
	out := append(dst[:0], netProto, byte(len(addrBytes)))
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], addrPort.Port())
	out = append(out, p[:]...)
	return append(out, addrBytes...)
}

// DecodeL4Open parses an L4_OPEN or L4_UDP target address.
func DecodeL4Open(payload []byte) (netProto uint8, addrPort netip.AddrPort, rest []byte, err error) {
	if len(payload) < 4 {
		return 0, netip.AddrPort{}, nil, errors.New("cake: short L4 target")
	}
	addrLen := int(payload[1])
	if (addrLen != 4 && addrLen != 16) || len(payload) < 4+addrLen {
		return 0, netip.AddrPort{}, nil, errors.New("cake: invalid L4 address length")
	}
	addr, ok := netip.AddrFromSlice(payload[4 : 4+addrLen])
	if !ok {
		return 0, netip.AddrPort{}, nil, errors.New("cake: invalid L4 IP")
	}
	port := binary.BigEndian.Uint16(payload[2:4])
	return payload[0], netip.AddrPortFrom(addr, port), payload[4+addrLen:], nil
}

// EncodeTelemetry encodes per-worker quality telemetry (15 bytes).
func EncodeTelemetry(tier PathTier, lossPermille uint16, deliveryBps uint32, rttMs uint16, queueDepth uint16) [11]byte {
	var b [11]byte
	b[0] = byte(tier)
	binary.BigEndian.PutUint16(b[1:3], lossPermille)
	binary.BigEndian.PutUint32(b[3:7], deliveryBps)
	binary.BigEndian.PutUint16(b[7:9], rttMs)
	binary.BigEndian.PutUint16(b[9:11], queueDepth)
	return b
}

// DecodeTelemetry parses a Telemetry frame payload.
func DecodeTelemetry(b []byte) (tier PathTier, lossPermille uint16, deliveryBps uint32, rttMs, queueDepth uint16, ok bool) {
	if len(b) != 11 {
		return 0, 0, 0, 0, 0, false
	}
	return PathTier(b[0]), binary.BigEndian.Uint16(b[1:3]), binary.BigEndian.Uint32(b[3:7]),
		binary.BigEndian.Uint16(b[7:9]), binary.BigEndian.Uint16(b[9:11]), true
}

// EncodePingPong encodes a timestamp + measured Rx loss permille (10 bytes).
func EncodePingPong(txNano int64, rxLossPermille uint16) [10]byte {
	var b [10]byte
	binary.BigEndian.PutUint64(b[0:8], uint64(txNano))
	binary.BigEndian.PutUint16(b[8:10], rxLossPermille)
	return b
}

// DecodePingPong parses a Ping or Pong payload.
func DecodePingPong(b []byte) (txNano int64, rxLossPermille uint16, ok bool) {
	if len(b) != 10 {
		return 0, 0, false
	}
	return int64(binary.BigEndian.Uint64(b[0:8])), binary.BigEndian.Uint16(b[8:10]), true
}
