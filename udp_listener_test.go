package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"wdtt.local/proto"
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

func TestOpportunisticUDPListenerRoundTripAndFilter(t *testing.T) {
	listener, err := listenOpportunisticUDP(
		"udp4",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		opportunisticUDPListenConfig{
			Backlog:        8,
			AcceptFilter:   func(payload []byte) bool { return bytes.HasPrefix(payload, []byte("ok:")) },
			ReadBatchSize:  4,
			WriteBatchSize: 4,
			WriteQueueSize: 8,
		},
	)
	if err != nil {
		t.Fatalf("listenOpportunisticUDP: %v", err)
	}
	defer listener.Close()
	if listener.batchRead == nil {
		t.Fatal("Linux UDP listener did not enable batch read")
	}

	client, err := net.DialUDP("udp4", nil, listener.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer client.Close()

	accepted := make(chan net.PacketConn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, _, acceptError := listener.Accept()
		if acceptError != nil {
			acceptErr <- acceptError
			return
		}
		accepted <- conn
	}()

	if _, err = client.Write([]byte("reject")); err != nil {
		t.Fatalf("write rejected datagram: %v", err)
	}
	select {
	case err = <-acceptErr:
		t.Fatalf("Accept returned after rejected datagram: %v", err)
	case <-accepted:
		t.Fatal("Accept returned a connection for a rejected datagram")
	case <-time.After(30 * time.Millisecond):
	}

	request := []byte("ok:request")
	if _, err = client.Write(request); err != nil {
		t.Fatalf("write accepted datagram: %v", err)
	}

	var serverConn net.PacketConn
	select {
	case serverConn = <-accepted:
	case err = <-acceptErr:
		t.Fatalf("Accept: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Accept timed out")
	}
	defer serverConn.Close()

	if err = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buffer := make([]byte, 64)
	n, remote, err := serverConn.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if !bytes.Equal(buffer[:n], request) {
		t.Fatalf("server payload = %q, want %q", buffer[:n], request)
	}

	response := []byte("response")
	if n, err = serverConn.WriteTo(response, remote); err != nil || n != len(response) {
		t.Fatalf("server WriteTo = (%d, %v)", n, err)
	}
	if err = client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("client SetReadDeadline: %v", err)
	}
	n, err = client.Read(buffer)
	if err != nil {
		t.Fatalf("client Read: %v", err)
	}
	if !bytes.Equal(buffer[:n], response) {
		t.Fatalf("client payload = %q, want %q", buffer[:n], response)
	}
}

func TestOpportunisticUDPListenerKeepsAcceptedConnectionAfterClose(t *testing.T) {
	listener, err := listenOpportunisticUDP(
		"udp4",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		opportunisticUDPListenConfig{},
	)
	if err != nil {
		t.Fatalf("listenOpportunisticUDP: %v", err)
	}

	client, err := net.DialUDP("udp4", nil, listener.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer client.Close()
	if _, err = client.Write([]byte("hello")); err != nil {
		t.Fatalf("client Write: %v", err)
	}

	serverConn, remote, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if err = listener.Close(); err != nil {
		t.Fatalf("listener Close: %v", err)
	}
	if _, _, err = listener.Accept(); !errors.Is(err, errOpportunisticUDPListenerClosed) {
		t.Fatalf("Accept after Close error = %v", err)
	}

	response := []byte("still-alive")
	if n, writeErr := serverConn.WriteTo(response, remote); writeErr != nil || n != len(response) {
		t.Fatalf("server WriteTo after listener Close = (%d, %v)", n, writeErr)
	}
	if err = client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buffer := make([]byte, 64)
	n, err := client.Read(buffer)
	if err != nil {
		t.Fatalf("client Read: %v", err)
	}
	if !bytes.Equal(buffer[:n], response) {
		t.Fatalf("response = %q, want %q", buffer[:n], response)
	}
	if err = serverConn.Close(); err != nil {
		t.Fatalf("server connection Close: %v", err)
	}
}

func TestOpportunisticUDPListenerSupportsObfsControlAndDataRoundTrip(t *testing.T) {
	encodedKey, err := proto.GenerateObfsKey()
	if err != nil {
		t.Fatalf("GenerateObfsKey: %v", err)
	}
	key, err := proto.ParseObfsKey(encodedKey)
	if err != nil {
		t.Fatalf("ParseObfsKey: %v", err)
	}
	listener, err := listenWrapped(
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
	)
	if err != nil {
		t.Fatalf("listenWrapped: %v", err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, addr, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer conn.Close()
		if deadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
			serverDone <- deadlineErr
			return
		}
		buf := make([]byte, 2048)
		plain := make([]byte, 2048)
		cfg := proto.NewObfsConfig()
		state := proto.NewObfsState()

		n, _, readErr := conn.ReadFrom(buf)
		if readErr != nil {
			serverDone <- readErr
			return
		}
		m, openErr := proto.OpenControl(key, buf[:n], plain)
		if openErr != nil {
			serverDone <- openErr
			return
		}
		if !bytes.Equal(plain[:m], []byte("wrapped-ctrl-ping")) {
			serverDone <- errors.New("unexpected control request")
			return
		}
		replyCtrl, _ := proto.SealControl(nil, key, []byte("wrapped-ctrl-pong"), cfg, state)
		if _, writeErr := conn.WriteTo(replyCtrl, addr); writeErr != nil {
			serverDone <- writeErr
			return
		}

		n, _, readErr = conn.ReadFrom(buf)
		if readErr != nil {
			serverDone <- readErr
			return
		}
		m, openErr = proto.UnmaskData(key, buf[:n], plain)
		if openErr != nil {
			serverDone <- openErr
			return
		}
		maskedPong, _ := proto.MaskData(nil, key, append([]byte("pong:"), plain[:m]...), cfg, state)
		if _, writeErr := conn.WriteTo(maskedPong, addr); writeErr != nil {
			serverDone <- writeErr
			return
		}
		serverDone <- nil
	}()

	clientUDP, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatalf("client ListenUDP: %v", err)
	}
	defer clientUDP.Close()
	_ = clientUDP.SetDeadline(time.Now().Add(3 * time.Second))
	cfg := proto.NewObfsConfig()
	state := proto.NewObfsState()

	reqCtrl, _ := proto.SealControl(nil, key, []byte("wrapped-ctrl-ping"), cfg, state)
	if _, err = clientUDP.WriteTo(reqCtrl, listener.Addr()); err != nil {
		t.Fatalf("client ctrl WriteTo: %v", err)
	}
	buf := make([]byte, 2048)
	plain := make([]byte, 2048)
	n, _, err := clientUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ctrl ReadFrom: %v", err)
	}
	m, err := proto.OpenControl(key, buf[:n], plain)
	if err != nil || !bytes.Equal(plain[:m], []byte("wrapped-ctrl-pong")) {
		t.Fatalf("ctrl reply = %q, err=%v", plain[:m], err)
	}

	wgDummy := make([]byte, 48)
	wgDummy[0] = 4
	reqData, _ := proto.MaskData(nil, key, wgDummy, cfg, state)
	if _, err = clientUDP.WriteTo(reqData, listener.Addr()); err != nil {
		t.Fatalf("client data WriteTo: %v", err)
	}
	n, _, err = clientUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client data ReadFrom: %v", err)
	}
	m, err = proto.UnmaskData(key, buf[:n], plain)
	if err != nil || !bytes.Equal(plain[:m], append([]byte("pong:"), wgDummy...)) {
		t.Fatalf("data reply mismatch: err=%v, len=%d", err, m)
	}

	select {
	case err = <-serverDone:
		if err != nil {
			t.Fatalf("wrapped obfs server: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wrapped obfs server did not finish")
	}
}
