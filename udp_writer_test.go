package main

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

type testUDPPacketWriter struct {
	mu sync.Mutex

	calls   [][]byte
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	err     error
	n       int
}

func (w *testUDPPacketWriter) WriteTo(payload []byte, _ net.Addr) (int, error) {
	w.mu.Lock()
	w.calls = append(w.calls, bytes.Clone(payload))
	w.mu.Unlock()

	if w.entered != nil {
		w.once.Do(func() { close(w.entered) })
	}
	if w.release != nil {
		<-w.release
	}
	if w.err != nil {
		return w.n, w.err
	}
	if w.n > 0 {
		return w.n, nil
	}
	return len(payload), nil
}

func (w *testUDPPacketWriter) callCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.calls)
}

type testUDPBatchResult struct {
	n   int
	err error
}

type testUDPBatchWriter struct {
	mu sync.Mutex

	calls   [][][]byte
	results []testUDPBatchResult
}

func (w *testUDPBatchWriter) WriteBatch(messages []ipv4.Message, _ int) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	call := make([][]byte, len(messages))
	for i := range messages {
		if len(messages[i].Buffers) > 0 {
			call[i] = bytes.Clone(messages[i].Buffers[0])
		}
	}
	w.calls = append(w.calls, call)
	if len(w.results) == 0 {
		return len(messages), nil
	}
	result := w.results[0]
	w.results = w.results[1:]
	return result.n, result.err
}

func (w *testUDPBatchWriter) snapshotCalls() [][][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	result := make([][][]byte, len(w.calls))
	for i := range w.calls {
		result[i] = make([][]byte, len(w.calls[i]))
		for j := range w.calls[i] {
			result[i][j] = bytes.Clone(w.calls[i][j])
		}
	}
	return result
}

type testUDPWriteOutcome struct {
	n   int
	err error
}

func waitForUDPWriterQueue(t *testing.T, writer *opportunisticUDPWriter, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for writer.queueDepth() < want {
		if time.Now().After(deadline) {
			t.Fatalf("write queue depth = %d, want at least %d", writer.queueDepth(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func receiveUDPWriteOutcome(t *testing.T, outcome <-chan testUDPWriteOutcome) testUDPWriteOutcome {
	t.Helper()
	select {
	case result := <-outcome:
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UDP write result")
		return testUDPWriteOutcome{}
	}
}

func waitForStatsCondition(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for UDP writer stats")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestOpportunisticUDPWriterSendsSinglePacketImmediately(t *testing.T) {
	direct := &testUDPPacketWriter{}
	batch := &testUDPBatchWriter{}
	writer := newOpportunisticUDPWriter(direct, batch, 8, 16)
	defer writer.Close()

	payload := []byte("single")
	n, err := writer.WriteTo(payload, &net.UDPAddr{Port: 12345})
	if err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("WriteTo n = %d, want %d", n, len(payload))
	}
	waitForStatsCondition(t, func() bool {
		return direct.callCount() == 1
	})
	if calls := batch.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("batch writes = %d, want 0", len(calls))
	}
	stats := writer.stats.snapshot()
	if stats.SingleWrites != 1 || stats.BatchCalls != 0 || stats.WriteErrors != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestOpportunisticUDPWriterBatchesConcurrentFollowersInOrder(t *testing.T) {
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	batch := &testUDPBatchWriter{}
	writer := newOpportunisticUDPWriter(direct, batch, 8, 16)
	defer writer.Close()

	n, err := writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	if err != nil || n != len("leader") {
		t.Fatalf("leader WriteTo = (%d, %v)", n, err)
	}
	select {
	case <-direct.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("leader did not enter direct write")
	}

	const followerCount = 6
	for i := 0; i < followerCount; i++ {
		payload := []byte{byte(i + 1)}
		n, err := writer.WriteTo(payload, &net.UDPAddr{Port: 20000 + int(payload[0])})
		if err != nil || n != 1 {
			t.Fatalf("follower %d WriteTo = (%d, %v)", i, n, err)
		}
	}
	waitForUDPWriterQueue(t, writer, followerCount)
	close(direct.release)

	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().BatchMessages == followerCount
	})

	calls := batch.snapshotCalls()
	if len(calls) != 1 {
		t.Fatalf("batch calls = %d, want 1", len(calls))
	}
	if len(calls[0]) != followerCount {
		t.Fatalf("batch size = %d, want %d", len(calls[0]), followerCount)
	}
	for i := range calls[0] {
		want := []byte{byte(i + 1)}
		if !bytes.Equal(calls[0][i], want) {
			t.Fatalf("batch payload %d = %v, want %v", i, calls[0][i], want)
		}
	}
	stats := writer.stats.snapshot()
	if stats.SingleWrites != 1 || stats.BatchCalls != 1 ||
		stats.BatchMessages != followerCount ||
		stats.QueueHighWater < followerCount {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestOpportunisticUDPWriterReportsPartialBatchError(t *testing.T) {
	writeErr := errors.New("injected batch failure")
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	batch := &testUDPBatchWriter{
		results: []testUDPBatchResult{{n: 1, err: writeErr}},
	}
	writer := newOpportunisticUDPWriter(direct, batch, 8, 16)
	defer writer.Close()

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered
	for i := 0; i < 3; i++ {
		_, _ = writer.WriteTo([]byte{byte(i + 1)}, &net.UDPAddr{Port: 20001 + i})
	}
	waitForUDPWriterQueue(t, writer, 3)
	close(direct.release)

	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().WriteErrors == 2
	})
	stats := writer.stats.snapshot()
	if stats.PartialBatchWrites != 1 || stats.BatchMessages != 1 || stats.WriteErrors != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestOpportunisticUDPWriterRejectsNoProgressBatch(t *testing.T) {
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	batch := &testUDPBatchWriter{
		results: []testUDPBatchResult{{n: 0}},
	}
	writer := newOpportunisticUDPWriter(direct, batch, 8, 16)
	defer writer.Close()

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered
	for i := 0; i < 2; i++ {
		_, _ = writer.WriteTo([]byte{byte(i + 1)}, &net.UDPAddr{Port: 20001 + i})
	}
	waitForUDPWriterQueue(t, writer, 2)
	close(direct.release)

	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().WriteErrors == 2
	})
	stats := writer.stats.snapshot()
	if stats.PartialBatchWrites != 1 || stats.WriteErrors != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestOpportunisticUDPWriterContinuesAfterPartialBatchWithoutError(t *testing.T) {
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	batch := &testUDPBatchWriter{
		results: []testUDPBatchResult{
			{n: 1},
			{n: 2},
		},
	}
	writer := newOpportunisticUDPWriter(direct, batch, 8, 16)
	defer writer.Close()

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered
	for i := 0; i < 3; i++ {
		_, _ = writer.WriteTo([]byte{byte(i + 1)}, &net.UDPAddr{Port: 20001 + i})
	}
	waitForUDPWriterQueue(t, writer, 3)
	close(direct.release)

	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().BatchMessages == 3
	})
	stats := writer.stats.snapshot()
	if stats.BatchCalls != 2 || stats.BatchMessages != 3 ||
		stats.PartialBatchWrites != 1 || stats.WriteErrors != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestOpportunisticUDPWriterReportsShortDirectWrite(t *testing.T) {
	direct := &testUDPPacketWriter{n: 2}
	writer := newOpportunisticUDPWriter(direct, &testUDPBatchWriter{}, 8, 16)
	defer writer.Close()

	n, err := writer.WriteTo([]byte("short"), &net.UDPAddr{Port: 12345})
	if err != nil || n != len("short") {
		t.Fatalf("WriteTo = (%d, %v), want (%d, nil)", n, err, len("short"))
	}
	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().WriteErrors == 1
	})
	stats := writer.stats.snapshot()
	if stats.SingleWrites != 1 || stats.WriteErrors != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}
