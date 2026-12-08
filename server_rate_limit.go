package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxWorkersPerAccess = 0
	defaultMaxHandshakes       = 32
	defaultHandshakeRate       = 24.0
	defaultClientMbps          = 0.0
)

type tokenBucket struct {
	enabled atomic.Bool
	mu      sync.Mutex
	rate    float64
	burst   float64
	tokens  float64
	last    time.Time
}

func newTokenBucket(rate, burst float64) *tokenBucket {
	now := time.Now()
	bucket := &tokenBucket{rate: rate, burst: burst, tokens: burst, last: now}
	bucket.enabled.Store(rate > 0)
	return bucket
}

func (b *tokenBucket) allow(amount float64) bool {
	if b == nil || amount <= 0 || !b.enabled.Load() {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rate <= 0 {
		return true
	}
	b.refill(time.Now())
	if b.tokens < amount {
		return false
	}
	b.tokens -= amount
	return true
}

func (b *tokenBucket) wait(ctx context.Context, amount int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b == nil || amount <= 0 || !b.enabled.Load() {
		return nil
	}
	need := float64(amount)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.mu.Lock()
		if b.rate <= 0 {
			b.mu.Unlock()
			return nil
		}
		if need > b.burst {
			b.mu.Unlock()
			return errors.New("packet exceeds rate limiter burst capacity")
		}
		now := time.Now()
		b.refill(now)
		if b.tokens >= need {
			b.tokens -= need
			b.mu.Unlock()
			return nil
		}
		missing := need - b.tokens
		// Keep accumulated credit while waiting. Consuming a partial packet
		// here makes concurrent workers repeatedly destroy each other's
		// allowance and can stall a rate-limited access below its limit.
		wait := min(100*time.Millisecond, time.Duration(missing/b.rate*float64(time.Second)))
		b.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (b *tokenBucket) refill(now time.Time) {
	if now.Before(b.last) {
		b.last = now
		return
	}
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
}

var (
	handshakeSlots        = make(chan struct{}, defaultMaxHandshakes)
	handshakeRateLimiter  = newTokenBucket(defaultHandshakeRate, defaultHandshakeRate*2)
	handshakeFailures     int64
	handshakeThrottles    int64
	workerLimitRejections int64
	reconnectCount        int64
)

func configureHandshakeLimits(maxConcurrent int, rate float64) {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if rate < 1 {
		rate = 1
	}
	handshakeSlots = make(chan struct{}, maxConcurrent)
	handshakeRateLimiter = newTokenBucket(rate, rate*2)
}

func acquireHandshake(ctx context.Context) (func(), bool) {
	if err := handshakeRateLimiter.wait(ctx, 1); err != nil {
		atomic.AddInt64(&handshakeThrottles, 1)
		return func() {}, false
	}
	select {
	case handshakeSlots <- struct{}{}:
		return func() { <-handshakeSlots }, true
	case <-ctx.Done():
		atomic.AddInt64(&handshakeThrottles, 1)
		return func() {}, false
	}
}

type procCPUSample struct {
	total uint64
	idle  uint64
}

type procNetworkSample struct {
	rxBytes uint64
	txBytes uint64
	drops   uint64
}

var (
	runtimeCPUMilli      int64
	runtimeMemoryMilli   int64
	runtimeNetworkRxKbps int64
	runtimeNetworkTxKbps int64
	runtimePacketDrops   int64
)

func systemMetricsLoop(ctx context.Context) {
	iface := getDefaultInterface()
	previousCPU, _ := readProcCPU()
	previousNetwork, _ := readProcNetwork(iface)
	previousAt := time.Now()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			currentCPU, cpuErr := readProcCPU()
			if cpuErr == nil && currentCPU.total > previousCPU.total {
				totalDelta := currentCPU.total - previousCPU.total
				idleDelta := currentCPU.idle - previousCPU.idle
				busy := float64(totalDelta-idleDelta) / float64(totalDelta) * 100
				atomic.StoreInt64(&runtimeCPUMilli, int64(busy*1000))
				previousCPU = currentCPU
			}
			if memory, err := readProcMemoryPercent(); err == nil {
				atomic.StoreInt64(&runtimeMemoryMilli, int64(memory*1000))
			}
			currentNetwork, netErr := readProcNetwork(iface)
			elapsed := now.Sub(previousAt).Seconds()
			if netErr == nil && elapsed > 0 {
				if currentNetwork.rxBytes >= previousNetwork.rxBytes {
					rxMbps := float64(currentNetwork.rxBytes-previousNetwork.rxBytes) * 8 / elapsed / 1_000_000
					atomic.StoreInt64(&runtimeNetworkRxKbps, int64(rxMbps*1000))
				}
				if currentNetwork.txBytes >= previousNetwork.txBytes {
					txMbps := float64(currentNetwork.txBytes-previousNetwork.txBytes) * 8 / elapsed / 1_000_000
					atomic.StoreInt64(&runtimeNetworkTxKbps, int64(txMbps*1000))
				}
				udpDrops, _ := readProcUDPDrops()
				atomic.StoreInt64(
					&runtimePacketDrops,
					int64(currentNetwork.drops+udpDrops),
				)
				previousNetwork = currentNetwork
				previousAt = now
			}
		}
	}
}

func runtimeCPUPercent() float64 {
	return float64(atomic.LoadInt64(&runtimeCPUMilli)) / 1000
}

func runtimeMemoryPercent() float64 {
	return float64(atomic.LoadInt64(&runtimeMemoryMilli)) / 1000
}

func readProcCPU() (procCPUSample, error) {
	file, err := os.Open("/proc/stat")
	if err != nil {
		return procCPUSample{}, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		return procCPUSample{}, errors.New("/proc/stat is empty")
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return procCPUSample{}, errors.New("unexpected /proc/stat cpu row")
	}
	values := make([]uint64, 0, len(fields)-1)
	for _, field := range fields[1:] {
		value, parseErr := strconv.ParseUint(field, 10, 64)
		if parseErr != nil {
			return procCPUSample{}, parseErr
		}
		values = append(values, value)
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	idle := values[3]
	if len(values) > 4 {
		idle += values[4]
	}
	return procCPUSample{total: total, idle: idle}, nil
}

func readProcMemoryPercent() (float64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	var total, available uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, parseErr := strconv.ParseUint(fields[1], 10, 64)
		if parseErr != nil {
			continue
		}
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			total = value
		case "MemAvailable":
			available = value
		}
	}
	if total == 0 || available > total {
		return 0, errors.New("invalid /proc/meminfo")
	}
	return float64(total-available) / float64(total) * 100, nil
}

func readProcNetwork(iface string) (procNetworkSample, error) {
	file, err := os.Open("/proc/net/dev")
	if err != nil {
		return procNetworkSample{}, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	prefix := iface + ":"
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
		if len(fields) < 16 {
			return procNetworkSample{}, fmt.Errorf("invalid /proc/net/dev row for %s", iface)
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		rxDrop, err2 := strconv.ParseUint(fields[3], 10, 64)
		tx, err3 := strconv.ParseUint(fields[8], 10, 64)
		txDrop, err4 := strconv.ParseUint(fields[11], 10, 64)
		if err := errors.Join(err1, err2, err3, err4); err != nil {
			return procNetworkSample{}, err
		}
		return procNetworkSample{rxBytes: rx, txBytes: tx, drops: rxDrop + txDrop}, nil
	}
	if err := scanner.Err(); err != nil {
		return procNetworkSample{}, err
	}
	return procNetworkSample{}, fmt.Errorf("network interface %s not found", iface)
}

func readProcUDPDrops() (uint64, error) {
	data, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return 0, err
	}
	lines := strings.Split(string(data), "\n")
	for index := 0; index+1 < len(lines); index++ {
		if !strings.HasPrefix(lines[index], "Udp:") || !strings.HasPrefix(lines[index+1], "Udp:") {
			continue
		}
		headers := strings.Fields(strings.TrimPrefix(lines[index], "Udp:"))
		values := strings.Fields(strings.TrimPrefix(lines[index+1], "Udp:"))
		if len(headers) != len(values) {
			return 0, errors.New("invalid /proc/net/snmp Udp rows")
		}
		var drops uint64
		for position, header := range headers {
			if header != "InErrors" && header != "SndbufErrors" {
				continue
			}
			value, parseErr := strconv.ParseUint(values[position], 10, 64)
			if parseErr != nil {
				return 0, parseErr
			}
			drops += value
		}
		return drops, nil
	}
	return 0, errors.New("/proc/net/snmp has no Udp rows")
}
