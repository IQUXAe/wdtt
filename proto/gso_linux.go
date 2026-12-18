//go:build linux

package proto

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const (
	// MaxUDPGSOBytes caps one UDP_SEGMENT super-packet below the 64 KiB IP/UDP limit.
	MaxUDPGSOBytes = 60 * 1024
	// UDPGROOOBSize is the control buffer size needed for a UDP_GRO cmsg.
	UDPGROOOBSize = 64
	// UDPGROReceiveBufSize holds a coalesced GRO UDP datagram up to 64 KiB.
	UDPGROReceiveBufSize = 65536
)

// EnableUDPGRO enables Linux/Android UDP_GRO on uc as best effort.
func EnableUDPGRO(uc *net.UDPConn) bool {
	if uc == nil {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var optErr error
	if ctrlErr := raw.Control(func(fd uintptr) {
		optErr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
	}); ctrlErr != nil || optErr != nil {
		return false
	}
	return true
}

// ParseUDPGROSize extracts the segment size from an inbound UDP_GRO control message.
func ParseUDPGROSize(oob []byte) int {
	if len(oob) == 0 {
		return 0
	}
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, scm := range scms {
		if (scm.Header.Level == unix.SOL_UDP || scm.Header.Level == unix.IPPROTO_UDP) &&
			scm.Header.Type == unix.UDP_GRO && len(scm.Data) >= 2 {
			return int(binary.NativeEndian.Uint16(scm.Data[:2]))
		}
	}
	return 0
}

// DispatchUDPGROPayload splits a GRO-coalesced buffer into individual UDP payloads.
func DispatchUDPGROPayload(payload, oob []byte, emit func([]byte)) {
	segSize := ParseUDPGROSize(oob)
	if segSize <= 0 || segSize >= len(payload) {
		emit(payload)
		return
	}
	for off := 0; off < len(payload); off += segSize {
		end := off + segSize
		if end > len(payload) {
			end = len(payload)
		}
		emit(payload[off:end])
	}
}

// BuildUDPGSOCMsg encodes a UDP_SEGMENT socket control message into oob.
func BuildUDPGSOCMsg(oob []byte, segSize uint16) []byte {
	need := unix.CmsgSpace(2)
	if cap(oob) < need {
		oob = make([]byte, need)
	} else {
		oob = oob[:need]
	}
	clear(oob)
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	cmsg.Level = unix.SOL_UDP
	cmsg.Type = unix.UDP_SEGMENT
	cmsg.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):unix.CmsgLen(0)+2], segSize)
	return oob[:need]
}

// SplitGSOTrain returns the longest prefix (>= 2) sharing one destination and segment size.
func SplitGSOTrain(msgs []ipv4.Message) (runLen int, segSize uint16) {
	if len(msgs) < 2 {
		return 0, 0
	}
	firstLen := len(msgs[0].Buffers[0])
	if firstLen <= 0 || firstLen > 1500 {
		return 0, 0
	}
	firstAddr := addrPortFromNetAddr(msgs[0].Addr)
	total := firstLen
	run := 1
	for i := 1; i < len(msgs); i++ {
		pktLen := len(msgs[i].Buffers[0])
		if pktLen <= 0 || pktLen > firstLen || total+pktLen > MaxUDPGSOBytes {
			break
		}
		if addrPortFromNetAddr(msgs[i].Addr) != firstAddr {
			break
		}
		total += pktLen
		run++
		// Only the final segment in a UDP_SEGMENT train may be shorter than segSize.
		if pktLen < firstLen {
			break
		}
	}
	if run < 2 {
		return 0, 0
	}
	return run, uint16(firstLen)
}

func addrPortFromNetAddr(addr net.Addr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		ap := ua.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func isGSOKernelUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOPROTOOPT) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EIO)
}

func writeGSORun(uc *net.UDPConn, msgs []ipv4.Message, gsoBuf, oob []byte, segSize uint16) ([]byte, error) {
	need := 0
	for i := range msgs {
		need += len(msgs[i].Buffers[0])
	}
	if cap(gsoBuf) < need {
		gsoBuf = make([]byte, need)
	} else {
		gsoBuf = gsoBuf[:need]
	}
	off := 0
	for i := range msgs {
		off += copy(gsoBuf[off:], msgs[i].Buffers[0])
	}
	cmsg := BuildUDPGSOCMsg(oob, segSize)
	addr := msgs[0].Addr
	if addr == nil {
		_, _, err := uc.WriteMsgUDP(gsoBuf, cmsg, nil)
		return gsoBuf, err
	}
	_, _, err := uc.WriteMsgUDPAddrPort(gsoBuf, cmsg, addrPortFromNetAddr(addr))
	return gsoBuf, err
}

// SendBatchWithGSO sends uniform-sized consecutive runs via Linux/Android UDP_SEGMENT,
// falling back seamlessly to sendmmsg/WriteBatch on mixed sizes or unsupported kernels.
func SendBatchWithGSO(
	uc *net.UDPConn,
	msgs []ipv4.Message,
	gsoBuf, oob []byte,
	gsoDisabled *atomic.Bool,
	fallback func([]ipv4.Message) error,
) error {
	if uc == nil || (gsoDisabled != nil && gsoDisabled.Load()) || len(msgs) < 2 {
		return fallback(msgs)
	}
	plainStart := 0
	for i := 0; i < len(msgs); {
		runLen, segSize := SplitGSOTrain(msgs[i:])
		if runLen < 2 {
			i++
			continue
		}
		if plainStart < i {
			if err := fallback(msgs[plainStart:i]); err != nil {
				return err
			}
		}
		var err error
		gsoBuf, err = writeGSORun(uc, msgs[i:i+runLen], gsoBuf, oob, segSize)
		if err != nil {
			if isGSOKernelUnsupported(err) && gsoDisabled != nil {
				gsoDisabled.Store(true)
				return fallback(msgs[i:])
			}
			return err
		}
		i += runLen
		plainStart = i
	}
	if plainStart < len(msgs) {
		return fallback(msgs[plainStart:])
	}
	return nil
}
