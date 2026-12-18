package main

import (
	"context"
	"testing"
	"time"

	"cake-net/proto"
)

func TestCakeRelayFlowPinningAndCriticalDuplication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var cliPub [proto.X25519KeyLen]byte
	cliPub[0] = 7
	addr := [4]byte{10, 66, 66, 2}
	const sid = "cake_multipath_0123456"

	relay, att1, err := acquireCakeRelay(ctx, nil, sid, cliPub, addr, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(att1)
	_, att2, err := acquireCakeRelay(ctx, nil, sid, cliPub, addr, 2, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(att2)
	_, attStream, err := acquireCakeRelay(ctx, nil, sid, cliPub, addr, 3, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.release(attStream)

	att1.tier.Store(uint32(proto.PathTierUDP))
	att1.rttNs.Store(int64(20 * time.Millisecond))
	att2.tier.Store(uint32(proto.PathTierUDP))
	att2.rttNs.Store(int64(25 * time.Millisecond))
	attStream.tier.Store(uint32(proto.PathTierStream))
	attStream.rttNs.Store(int64(15 * time.Millisecond))

	// Critical small TCP SYN must duplicate to both fast UDP paths (never stream slot 3).
	synPkt := buildTestIPv4Packet([4]byte{1, 1, 1, 1}, addr, true, 443, 55000, 0x02)
	relay.dispatchL3Downlink(synPkt)
	if len(att1.downstream) != 1 || len(att2.downstream) != 1 || len(attStream.downstream) != 0 {
		t.Fatalf("SYN duplication = att1:%d att2:%d stream:%d, want 1/1/0", len(att1.downstream), len(att2.downstream), len(attStream.downstream))
	}
	proto.PutPacketBuf(<-att1.downstream)
	proto.PutPacketBuf(<-att2.downstream)

	// Regular bulk packet (>128B) for the same 5-tuple must stay pinned strictly to att1 only.
	bulkPkt := make([]byte, 200)
	copy(bulkPkt, buildTestIPv4Packet([4]byte{1, 1, 1, 1}, addr, true, 443, 55000, 0x10))
	for i := 0; i < 10; i++ {
		relay.dispatchL3Downlink(bulkPkt)
	}
	if len(att1.downstream) != 10 || len(att2.downstream) != 0 || len(attStream.downstream) != 0 {
		t.Fatalf("bulk pinning = att1:%d att2:%d stream:%d, want 10/0/0", len(att1.downstream), len(att2.downstream), len(attStream.downstream))
	}
	for len(att1.downstream) > 0 {
		proto.PutPacketBuf(<-att1.downstream)
	}
}
