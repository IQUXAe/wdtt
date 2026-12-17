package main

import (
	"testing"
	"time"
)

func TestConnectionPolicyDoesNotStickToTCPWhenUDPBecomesEligible(t *testing.T) {
	policy := newConnectionPolicy("", false)
	udpPath := connectionPath{endpoint: turnEndpoint{Host: "1.1.1.1", Port: "3478", Transport: turnTransportUDP}}
	tlsPath := connectionPath{endpoint: turnEndpoint{Host: "1.1.1.1", Port: "443", Transport: turnTransportTLS}}
	paths := []connectionPath{udpPath, tlsPath}

	now := time.Now()
	policy.excluded[udpPath.key()] = now.Add(90 * time.Second)

	lease1, _, _ := policy.tryAcquireLease(paths)
	if lease1 == nil || lease1.path.kind() != "tls" {
		t.Fatalf("first lease = %+v, want tls while udp excluded", lease1)
	}
	if !lease1.accept() {
		t.Fatal("accept tls lease")
	}

	// Simulate UDP cooldown expiry: the next worker must try UDP instead of sticking to tls.
	policy.mu.Lock()
	policy.excluded[udpPath.key()] = now.Add(-time.Second)
	policy.next = time.Time{}
	policy.mu.Unlock()

	lease2, _, _ := policy.tryAcquireLease(paths)
	if lease2 == nil || lease2.path.kind() != "udp" {
		t.Fatalf("second lease = %+v, want udp recovery instead of sticking to tls", lease2)
	}
}
