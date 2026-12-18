// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-FileCopyrightText: 2026 The Cake contributors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"cake-net/proto"
	"golang.org/x/net/ipv4"
)

type udpBatchWriter interface {
	WriteBatch([]ipv4.Message, int) (int, error)
}

type udpPacketWriter interface {
	WriteTo([]byte, net.Addr) (int, error)
}

type udpWriteItem struct {
	buf  []byte
	addr net.Addr
}

type opportunisticUDPWriteStats struct {
	singleWrites       atomic.Uint64
	batchCalls         atomic.Uint64
	batchMessages      atomic.Uint64
	partialBatchWrites atomic.Uint64
	writeErrors        atomic.Uint64
	queueHighWater     atomic.Uint64
}

type opportunisticUDPWriteStatsSnapshot struct {
	SingleWrites       uint64
	BatchCalls         uint64
	BatchMessages      uint64
	PartialBatchWrites uint64
	WriteErrors        uint64
	QueueHighWater     uint64
}

func (s *opportunisticUDPWriteStats) snapshot() opportunisticUDPWriteStatsSnapshot {
	if s == nil {
		return opportunisticUDPWriteStatsSnapshot{}
	}
	return opportunisticUDPWriteStatsSnapshot{
		SingleWrites:       s.singleWrites.Load(),
		BatchCalls:         s.batchCalls.Load(),
		BatchMessages:      s.batchMessages.Load(),
		PartialBatchWrites: s.partialBatchWrites.Load(),
		WriteErrors:        s.writeErrors.Load(),
		QueueHighWater:     s.queueHighWater.Load(),
	}
}

func (s *opportunisticUDPWriteStats) observeQueueDepth(depth int) {
	if s == nil || depth <= 0 {
		return
	}
	next := uint64(depth)
	for {
		current := s.queueHighWater.Load()
		if next <= current || s.queueHighWater.CompareAndSwap(current, next) {
			return
		}
	}
}

type opportunisticUDPWriter struct {
	direct       udpPacketWriter
	udpConn      *net.UDPConn
	batch        udpBatchWriter
	maxBatchSize int

	queue     chan udpWriteItem
	closed    atomic.Bool
	closedCh  chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once

	items       []udpWriteItem
	messages    []ipv4.Message
	buffers     [][]byte
	gsoBuf      []byte
	gsoOOB      []byte
	gsoDisabled atomic.Bool

	stats opportunisticUDPWriteStats
}

func newOpportunisticUDPWriter(
	direct udpPacketWriter,
	batch udpBatchWriter,
	maxBatchSize int,
	queueSize int,
) *opportunisticUDPWriter {
	if maxBatchSize < 2 {
		maxBatchSize = opportunisticUDPDefaultWriteBatchSize
	}
	if queueSize < maxBatchSize {
		queueSize = maxBatchSize
	}
	uc, _ := direct.(*net.UDPConn)
	writer := &opportunisticUDPWriter{
		direct:       direct,
		udpConn:      uc,
		batch:        batch,
		maxBatchSize: maxBatchSize,
		queue:        make(chan udpWriteItem, queueSize),
		closedCh:     make(chan struct{}),
		doneCh:       make(chan struct{}),
		items:        make([]udpWriteItem, maxBatchSize),
		messages:     make([]ipv4.Message, maxBatchSize),
		buffers:      make([][]byte, maxBatchSize),
		gsoBuf:       make([]byte, proto.MaxUDPGSOBytes),
		gsoOOB:       make([]byte, proto.UDPGROOOBSize),
	}
	go writer.run()
	return writer
}

func (w *opportunisticUDPWriter) getBuf(size int) []byte {
	return proto.GetPacketBuf(size)
}

func (w *opportunisticUDPWriter) putBuf(b []byte) {
	proto.PutPacketBuf(b)
}

func (w *opportunisticUDPWriter) WriteTo(payload []byte, addr net.Addr) (int, error) {
	return w.writeTo(payload, addr, nil, nil)
}

func (w *opportunisticUDPWriter) writeTo(
	payload []byte,
	addr net.Addr,
	connectionClosed <-chan struct{},
	writeDeadline <-chan struct{},
) (int, error) {
	if w == nil || w.direct == nil || w.closed.Load() {
		return 0, net.ErrClosed
	}
	if err := opportunisticUDPWriteCanceledError(connectionClosed, writeDeadline); err != nil {
		return 0, err
	}
	buf := w.getBuf(len(payload))
	copy(buf, payload)
	return w.enqueueOwned(buf, addr, connectionClosed, writeDeadline)
}

func (w *opportunisticUDPWriter) writeOwned(
	buf []byte,
	addr net.Addr,
	connectionClosed <-chan struct{},
	writeDeadline <-chan struct{},
) (int, error) {
	if w == nil || w.direct == nil || w.closed.Load() {
		w.putBuf(buf)
		return 0, net.ErrClosed
	}
	if err := opportunisticUDPWriteCanceledError(connectionClosed, writeDeadline); err != nil {
		w.putBuf(buf)
		return 0, err
	}
	return w.enqueueOwned(buf, addr, connectionClosed, writeDeadline)
}

func (w *opportunisticUDPWriter) enqueueOwned(
	buf []byte,
	addr net.Addr,
	connectionClosed <-chan struct{},
	writeDeadline <-chan struct{},
) (int, error) {
	item := udpWriteItem{buf: buf, addr: addr}

	// Fast non-blocking enqueue avoids double-select overhead on the hot path.
	select {
	case w.queue <- item:
		w.stats.observeQueueDepth(len(w.queue))
		return len(buf), nil
	default:
	}

	select {
	case w.queue <- item:
		w.stats.observeQueueDepth(len(w.queue))
		return len(buf), nil
	case <-w.closedCh:
		w.putBuf(buf)
		return 0, net.ErrClosed
	case <-connectionClosed:
		w.putBuf(buf)
		return 0, net.ErrClosed
	case <-writeDeadline:
		w.putBuf(buf)
		return 0, context.DeadlineExceeded
	}
}

func opportunisticUDPWriteCanceledError(
	connectionClosed <-chan struct{},
	writeDeadline <-chan struct{},
) error {
	select {
	case <-connectionClosed:
		return net.ErrClosed
	default:
	}
	select {
	case <-writeDeadline:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func (w *opportunisticUDPWriter) Close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		close(w.closedCh)
		<-w.doneCh
	})
}

func (w *opportunisticUDPWriter) queueDepth() int {
	return len(w.queue)
}

func (w *opportunisticUDPWriter) run() {
	defer close(w.doneCh)
	for {
		var first udpWriteItem
		select {
		case item := <-w.queue:
			first = item
		case <-w.closedCh:
			w.drainQueuedOnClose()
			return
		}

		w.items[0] = first
		count := 1
	drainLoop:
		for count < w.maxBatchSize {
			select {
			case item := <-w.queue:
				w.items[count] = item
				count++
			default:
				break drainLoop
			}
		}

		w.flushBatch(w.items[:count])
		for i := 0; i < count; i++ {
			w.putBuf(w.items[i].buf)
			w.items[i] = udpWriteItem{}
		}
	}
}

func (w *opportunisticUDPWriter) drainQueuedOnClose() {
	for {
		select {
		case item := <-w.queue:
			w.putBuf(item.buf)
		default:
			return
		}
	}
}

func (w *opportunisticUDPWriter) flushBatch(items []udpWriteItem) {
	if len(items) == 0 {
		return
	}
	if len(items) == 1 || w.batch == nil {
		for _, item := range items {
			w.writeSingle(item.buf, item.addr)
		}
		return
	}

	for i, item := range items {
		w.buffers[i] = item.buf
		w.messages[i] = ipv4.Message{
			Buffers: w.buffers[i : i+1],
			Addr:    item.addr,
		}
	}
	w.writeBatch(items, w.messages[:len(items)])
	for i := range items {
		w.buffers[i] = nil
		w.messages[i] = ipv4.Message{}
	}
}

func (w *opportunisticUDPWriter) writeSingle(payload []byte, addr net.Addr) {
	w.stats.singleWrites.Add(1)
	n, err := w.direct.WriteTo(payload, addr)
	if err == nil && n != len(payload) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.stats.writeErrors.Add(1)
	}
}

func (w *opportunisticUDPWriter) writeBatch(
	items []udpWriteItem,
	messages []ipv4.Message,
) {
	if w.udpConn != nil && !w.gsoDisabled.Load() {
		err := proto.SendBatchWithGSO(w.udpConn, messages, w.gsoBuf, w.gsoOOB, &w.gsoDisabled, func(rem []ipv4.Message) error {
			calls, sent, partial, bErr := proto.WriteIPv4Batch(w.batch, rem)
			w.stats.batchCalls.Add(uint64(calls))
			w.stats.batchMessages.Add(uint64(sent))
			w.stats.partialBatchWrites.Add(uint64(partial))
			if bErr != nil || sent < len(rem) {
				w.stats.writeErrors.Add(uint64(len(rem) - sent))
			}
			return bErr
		})
		if err == nil {
			w.stats.batchCalls.Add(1)
			w.stats.batchMessages.Add(uint64(len(items)))
			return
		}
		w.stats.writeErrors.Add(uint64(len(items)))
		return
	}
	calls, sent, partial, err := proto.WriteIPv4Batch(w.batch, messages)
	w.stats.batchCalls.Add(uint64(calls))
	w.stats.batchMessages.Add(uint64(sent))
	w.stats.partialBatchWrites.Add(uint64(partial))
	if err != nil || sent < len(items) {
		w.stats.writeErrors.Add(uint64(len(items) - sent))
	}
}
