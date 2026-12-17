package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestOpportunisticUDPWriterAppliesBackpressureAtQueueLimit(t *testing.T) {
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	writer := newOpportunisticUDPWriter(direct, &testUDPBatchWriter{}, 2, 2)
	defer writer.Close()

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered
	_, _ = writer.WriteTo([]byte{1}, &net.UDPAddr{Port: 20001})
	_, _ = writer.WriteTo([]byte{2}, &net.UDPAddr{Port: 20002})

	blocked := make(chan testUDPWriteOutcome, 1)
	go func() {
		n, err := writer.WriteTo([]byte("blocked"), &net.UDPAddr{Port: 10003})
		blocked <- testUDPWriteOutcome{n: n, err: err}
	}()
	select {
	case result := <-blocked:
		t.Fatalf("write bypassed full queue: %+v", result)
	case <-time.After(30 * time.Millisecond):
	}

	close(direct.release)
	if result := receiveUDPWriteOutcome(t, blocked); result.err != nil {
		t.Fatalf("blocked result = %+v", result)
	}
	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().BatchMessages >= 2
	})
	if stats := writer.stats.snapshot(); stats.QueueHighWater != 2 {
		t.Fatalf("queue high-water = %d, want 2", stats.QueueHighWater)
	}
}

func TestOpportunisticUDPWriterCancelsQueuedConnectionWrite(t *testing.T) {
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	batch := &testUDPBatchWriter{}
	writer := newOpportunisticUDPWriter(direct, batch, 2, 2)
	defer writer.Close()

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered
	_, _ = writer.WriteTo([]byte{1}, &net.UDPAddr{Port: 20001})
	_, _ = writer.WriteTo([]byte{2}, &net.UDPAddr{Port: 20002})

	connectionClosed := make(chan struct{})
	canceled := make(chan testUDPWriteOutcome, 1)
	go func() {
		n, err := writer.writeTo(
			[]byte("must-not-send"),
			&net.UDPAddr{Port: 10001},
			connectionClosed,
			nil,
		)
		canceled <- testUDPWriteOutcome{n: n, err: err}
	}()
	time.Sleep(15 * time.Millisecond)
	close(connectionClosed)

	result := receiveUDPWriteOutcome(t, canceled)
	if result.n != 0 || !errors.Is(result.err, net.ErrClosed) {
		t.Fatalf("canceled write result = %+v, want net.ErrClosed", result)
	}
	close(direct.release)
	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().BatchMessages == 2
	})
}

func TestOpportunisticUDPWriterHonorsDeadlineWhileQueueFull(t *testing.T) {
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	writer := newOpportunisticUDPWriter(direct, &testUDPBatchWriter{}, 2, 2)
	defer writer.Close()

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered
	_, _ = writer.WriteTo([]byte{1}, &net.UDPAddr{Port: 20001})
	_, _ = writer.WriteTo([]byte{2}, &net.UDPAddr{Port: 20002})

	deadline := make(chan struct{})
	expired := make(chan testUDPWriteOutcome, 1)
	go func() {
		n, err := writer.writeTo(
			[]byte("expired"),
			&net.UDPAddr{Port: 10003},
			nil,
			deadline,
		)
		expired <- testUDPWriteOutcome{n: n, err: err}
	}()
	close(deadline)

	result := receiveUDPWriteOutcome(t, expired)
	if result.n != 0 || !errors.Is(result.err, context.DeadlineExceeded) {
		t.Fatalf("expired write result = %+v, want context deadline exceeded", result)
	}
	if depth := writer.queueDepth(); depth != 2 {
		t.Fatalf("queue depth after expired write = %d, want 2", depth)
	}

	close(direct.release)
	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().BatchMessages == 2
	})
}

func TestOpportunisticUDPWriterCloseFailsQueuedFollowers(t *testing.T) {
	direct := &testUDPPacketWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	writer := newOpportunisticUDPWriter(direct, &testUDPBatchWriter{}, 2, 2)

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered
	_, _ = writer.WriteTo([]byte{1}, &net.UDPAddr{Port: 20001})
	_, _ = writer.WriteTo([]byte{2}, &net.UDPAddr{Port: 20002})

	blocked := make(chan testUDPWriteOutcome, 1)
	go func() {
		n, err := writer.WriteTo([]byte("blocked"), &net.UDPAddr{Port: 20003})
		blocked <- testUDPWriteOutcome{n: n, err: err}
	}()
	time.Sleep(15 * time.Millisecond)

	closed := make(chan struct{})
	go func() {
		writer.Close()
		close(closed)
	}()

	result := receiveUDPWriteOutcome(t, blocked)
	if !errors.Is(result.err, net.ErrClosed) {
		t.Fatalf("blocked write after Close error = %v, want net.ErrClosed", result.err)
	}
	close(direct.release)

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("writer Close did not finish")
	}

	if _, err := writer.WriteTo([]byte("late"), &net.UDPAddr{Port: 10001}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteTo after Close error = %v, want net.ErrClosed", err)
	}
}

func TestOpportunisticUDPWriterWriteOwnedBatchesWithoutExtraCopy(t *testing.T) {
	direct := &testUDPPacketWriter{entered: make(chan struct{}), release: make(chan struct{})}
	batch := &testUDPBatchWriter{}
	writer := newOpportunisticUDPWriter(direct, batch, 4, 8)
	defer writer.Close()

	_, _ = writer.WriteTo([]byte("leader"), &net.UDPAddr{Port: 10000})
	<-direct.entered

	owned1 := make([]byte, 4, 2048)
	copy(owned1, "pkt1")
	owned2 := make([]byte, 4, 2048)
	copy(owned2, "pkt2")
	if n, err := writer.writeOwned(owned1, &net.UDPAddr{Port: 10001}, nil, nil); err != nil || n != 4 {
		t.Fatalf("writeOwned 1 = (%d, %v)", n, err)
	}
	if n, err := writer.writeOwned(owned2, &net.UDPAddr{Port: 10002}, nil, nil); err != nil || n != 4 {
		t.Fatalf("writeOwned 2 = (%d, %v)", n, err)
	}
	close(direct.release)
	waitForStatsCondition(t, func() bool {
		return writer.stats.snapshot().BatchMessages >= 2
	})
}
