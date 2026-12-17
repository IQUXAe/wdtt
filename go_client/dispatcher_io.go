package main

import (
	"golang.org/x/net/ipv4"
	"wdtt.local/proto"
)

func (d *Dispatcher) writeLoop() {
	defer d.wg.Done()
	if batchConn := localIPv4BatchConn(d.localConn); batchConn != nil {
		d.writeBatchLoop(batchConn)
		return
	}
	for {
		select {
		case <-d.ctx.Done():
			return
		case pkt := <-d.ReturnCh:
			d.downlinkOrder.Observe(pkt)
			addrPtr := d.clientAddr.Load()
			if addrPtr == nil {
				proto.PutPacketBuf(pkt)
				continue
			}
			if _, err := d.localConn.WriteTo(pkt, *addrPtr); err != nil && d.ctx.Err() != nil {
				proto.PutPacketBuf(pkt)
				return
			}
			d.stats.TotalBytesDown.Add(int64(len(pkt)))
			proto.PutPacketBuf(pkt)
		}
	}
}

func (d *Dispatcher) writeBatchLoop(batchConn *ipv4.PacketConn) {
	pkts := make([][]byte, localRelayBatchSize)
	messages := make([]ipv4.Message, localRelayBatchSize)
	buffers := make([][]byte, localRelayBatchSize)

	for {
		var first []byte
		select {
		case <-d.ctx.Done():
			return
		case p := <-d.ReturnCh:
			first = p
		}
		pkts[0] = first
		count := d.drainReturnBatch(pkts, 1)
		if err := d.flushReturnBatch(batchConn, pkts[:count], messages[:count], buffers[:count]); err != nil && d.ctx.Err() != nil {
			return
		}
	}
}

func (d *Dispatcher) drainReturnBatch(pkts [][]byte, count int) int {
	for count < len(pkts) {
		select {
		case p := <-d.ReturnCh:
			pkts[count] = p
			count++
		default:
			return count
		}
	}
	return count
}

func (d *Dispatcher) flushReturnBatch(batchConn *ipv4.PacketConn, pkts [][]byte, messages []ipv4.Message, buffers [][]byte) error {
	addrPtr := d.clientAddr.Load()
	if addrPtr == nil {
		for i := range pkts {
			proto.PutPacketBuf(pkts[i])
			pkts[i] = nil
		}
		return nil
	}
	addr := *addrPtr
	var totalBytes int64
	for i, pkt := range pkts {
		d.downlinkOrder.Observe(pkt)
		totalBytes += int64(len(pkt))
		buffers[i] = pkt
		messages[i] = ipv4.Message{Buffers: buffers[i : i+1], Addr: addr}
	}
	var writeErr error
	if len(pkts) == 1 {
		_, writeErr = d.localConn.WriteTo(pkts[0], addr)
	} else {
		for sent := 0; sent < len(pkts); {
			n, err := batchConn.WriteBatch(messages[sent:], 0)
			if n > 0 {
				sent += n
			}
			if err != nil {
				writeErr = err
				break
			}
			if n == 0 {
				break
			}
		}
	}
	for i := range pkts {
		buffers[i] = nil
		messages[i] = ipv4.Message{}
		proto.PutPacketBuf(pkts[i])
		pkts[i] = nil
	}
	if writeErr == nil {
		d.stats.TotalBytesDown.Add(totalBytes)
	}
	return writeErr
}
