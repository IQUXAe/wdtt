package proto

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildTestIPv4TCP(srcPort, dstPort uint16, flags byte, payloadLen int) []byte {
	total := 40 + payloadLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[9] = 6
	copy(pkt[12:16], []byte{10, 66, 66, 2})
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[33] = flags
	return pkt
}

func buildTestIPv4UDP(srcPort, dstPort uint16, payloadLen int) []byte {
	total := 28 + payloadLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[9] = 17
	copy(pkt[12:16], []byte{10, 66, 66, 2})
	copy(pkt[16:20], []byte{8, 8, 8, 8})
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	return pkt
}

func TestFramesCoalescingAndL4RoundTrip(t *testing.T) {
	var buf []byte
	target := netip.MustParseAddrPort("93.184.216.34:443")
	openPayload := EncodeL4Open(nil, 6, target)
	buf = AppendFrame(buf, FrameL4Open, 77, openPayload, true)
	buf = AppendFrame(buf, FrameL4Data, 77, []byte("GET / HTTP/1.1"), true)
	tel := EncodeTelemetry(PathTierUDP, 5, 80_000_000, 22, 4)
	buf = AppendFrame(buf, FrameTelemetry, 0, tel[:], true)

	var seen []uint8
	err := ForEachFrame(buf, func(ft uint8, flowID uint32, payload []byte) error {
		seen = append(seen, ft)
		if ft == FrameL4Open {
			protoNum, ap, _, err := DecodeL4Open(payload)
			if err != nil || protoNum != 6 || ap != target {
				t.Fatalf("DecodeL4Open = (%d, %v, %v)", protoNum, ap, err)
			}
		} else if ft == FrameTelemetry {
			tier, loss, bps, rtt, q, ok := DecodeTelemetry(payload)
			if !ok || tier != PathTierUDP || loss != 5 || bps != 80_000_000 || rtt != 22 || q != 4 {
				t.Fatalf("DecodeTelemetry mismatch: %v %v %v %v %v %v", tier, loss, bps, rtt, q, ok)
			}
		}
		return nil
	})
	if err != nil || !bytes.Equal(seen, []uint8{FrameL4Open, FrameL4Data, FrameTelemetry}) {
		t.Fatalf("ForEachFrame = (%v, %v)", seen, err)
	}
}

func TestComputeFlowIDAndCriticalPacketDetection(t *testing.T) {
	syn := buildTestIPv4TCP(50000, 443, 0x02, 0)
	data := buildTestIPv4TCP(50000, 443, 0x10, 1000)
	other := buildTestIPv4TCP(50001, 443, 0x10, 1000)
	if ComputeFlowID(syn) != ComputeFlowID(data) {
		t.Fatal("same 5-tuple must yield same FlowID")
	}
	if ComputeFlowID(data) == ComputeFlowID(other) {
		t.Fatal("different ports should yield different FlowID")
	}
	if !IsSmallCriticalPacket(syn) {
		t.Fatal("TCP SYN should be critical")
	}
	if IsSmallCriticalPacket(data) {
		t.Fatal("1040B TCP data packet must not be duplicated")
	}
	dns := buildTestIPv4UDP(41111, 53, 40)
	if !IsSmallCriticalPacket(dns) {
		t.Fatal("DNS UDP query should be critical")
	}
}
