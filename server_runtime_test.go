package main

import (
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wdtt.local/proto"
)

type generationLeaseConn struct {
	deadlineSet atomic.Bool
}

func (c *generationLeaseConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *generationLeaseConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *generationLeaseConn) Close() error                     { return nil }
func (c *generationLeaseConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *generationLeaseConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *generationLeaseConn) SetDeadline(time.Time) error      { c.deadlineSet.Store(true); return nil }
func (c *generationLeaseConn) SetReadDeadline(time.Time) error  { return nil }
func (c *generationLeaseConn) SetWriteDeadline(time.Time) error { return nil }

func TestDeviceLogRefIsStableAndDoesNotExposeIdentifier(t *testing.T) {
	deviceID := "android-private-device-identifier"
	first := deviceLogRef(deviceID)
	second := deviceLogRef(deviceID)
	if first != second {
		t.Fatalf("device log reference is unstable: %q != %q", first, second)
	}
	if first == "" || strings.Contains(first, deviceID) || len(first) != 12 {
		t.Fatalf("device log reference exposes its source: %q", first)
	}
}

func TestWrapKeyStoreReturnsAuthenticatedAccessIdentity(t *testing.T) {
	store := newWrapKeyStore()
	if err := store.SetPasswords("owner-secret", []string{"client-secret"}); err != nil {
		t.Fatal(err)
	}
	key, err := proto.DeriveWrapKey("client-secret")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("GETCONF:9000|dev1|client-secret")
	wire, err := proto.SealControl(nil, key, payload, proto.NewObfsConfig(), proto.NewObfsState())
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, 256)
	selectedKey, identity, n, err := store.OpenControl(wire, dst)
	if err != nil {
		t.Fatal(err)
	}
	if identity.password != "client-secret" || identity.isMain || !strings.HasPrefix(identity.id, "pass:") {
		t.Fatalf("unexpected identity: %#v", identity)
	}
	if string(dst[:n]) != string(payload) {
		t.Fatalf("unexpected payload: %q", dst[:n])
	}
	if string(selectedKey) != string(key) {
		t.Fatal("selected key differs from authenticated key")
	}
}

func TestAccessWorkerLimitIsSharedByAllWorkers(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(2, 0)
	if limit := configuredAccessWorkerLimit(); limit != 2 {
		t.Fatalf("configured limit = %d, want 2", limit)
	}
	identity := accessIdentity{id: "pass:test", password: "secret"}

	_, releaseFirst, ok := acquireAccessWorker(identity)
	if !ok {
		t.Fatal("first worker rejected")
	}
	_, releaseSecond, ok := acquireAccessWorker(identity)
	if !ok {
		t.Fatal("second worker rejected")
	}
	if _, _, ok := acquireAccessWorker(identity); ok {
		t.Fatal("worker over the per-access limit was accepted")
	}
	releaseFirst()
	if _, releaseThird, ok := acquireAccessWorker(identity); !ok {
		t.Fatal("worker was not accepted after capacity release")
	} else {
		releaseThird()
	}
	releaseSecond()
}

func TestOwnerWorkersAreNotRestrictedByClientAccessLimit(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(2, 0)
	identity := accessIdentity{id: "main", password: "owner-secret", isMain: true}

	releases := make([]func(), 0, 5)
	for worker := 0; worker < 5; worker++ {
		_, release, ok := acquireAccessWorker(identity)
		if !ok {
			t.Fatalf("owner worker %d was restricted by the client access limit", worker)
		}
		releases = append(releases, release)
	}
	for _, release := range releases {
		release()
	}
}

func TestNewTransportSessionReplacesStaleWorkersWithoutRaisingLimit(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(3, 0)
	identity := accessIdentity{id: "pass:replace", password: "secret"}

	oldFirstConn := &generationLeaseConn{}
	_, oldFirst, releaseOldFirst, ok := acquireAccessWorkerSession(identity, oldFirstConn)
	if !ok {
		t.Fatal("first old worker rejected")
	}
	oldSecondConn := &generationLeaseConn{}
	_, _, releaseOldSecond, ok := acquireAccessWorkerSession(identity, oldSecondConn)
	if !ok {
		t.Fatal("second old worker rejected")
	}
	if !activateAccessSession(oldFirst, "device-one", "session-old-0001") {
		t.Fatal("initial transport session was not activated")
	}

	newConfigConn := &generationLeaseConn{}
	_, newConfig, releaseNewConfig, ok := acquireAccessWorkerSession(identity, newConfigConn)
	if !ok {
		t.Fatal("new config worker must fit the configured transition headroom")
	}
	if !activateAccessSession(newConfig, "device-one", "session-new-0002") {
		t.Fatal("new transport session was not activated")
	}
	if !oldFirstConn.deadlineSet.Load() || !oldSecondConn.deadlineSet.Load() {
		t.Fatal("stale transport workers were not closed")
	}

	newReleases := []func(){releaseNewConfig}
	for worker := 0; worker < 2; worker++ {
		_, _, release, accepted := acquireAccessWorkerSession(identity, &generationLeaseConn{})
		if !accepted {
			t.Fatalf("new generation worker %d was blocked by stale workers", worker)
		}
		newReleases = append(newReleases, release)
	}
	if _, _, _, accepted := acquireAccessWorkerSession(identity, &generationLeaseConn{}); accepted {
		t.Fatal("current generation exceeded the unchanged worker limit")
	}

	releaseOldFirst()
	releaseOldSecond()
	for _, release := range newReleases {
		release()
	}
}

func TestAuthenticatedConfigConnectionReplacesAFullStaleGeneration(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(3, 0)
	identity := accessIdentity{id: "pass:full-replace", password: "secret"}

	oldConnections := make([]*generationLeaseConn, 0, 3)
	oldReleases := make([]func(), 0, 3)
	for worker := 0; worker < 3; worker++ {
		connection := &generationLeaseConn{}
		_, lease, release, ok := acquireAccessWorkerSession(identity, connection)
		if !ok {
			t.Fatalf("old worker %d was rejected", worker)
		}
		if worker == 0 && !activateAccessSession(lease, "device-one", "session-old-0001") {
			t.Fatal("old generation was not activated")
		}
		oldConnections = append(oldConnections, connection)
		oldReleases = append(oldReleases, release)
	}

	newConnection := &generationLeaseConn{}
	_, newLease, releaseNew, ok := acquireAccessWorkerForSession(
		identity,
		newConnection,
		"device-one",
		"session-new-0002",
	)
	if !ok || newLease == nil {
		t.Fatal("authenticated GETCONF was blocked by a full stale generation")
	}
	for index, connection := range oldConnections {
		if !connection.deadlineSet.Load() {
			t.Fatalf("stale worker %d was not closed", index)
		}
	}

	newReleases := []func(){releaseNew}
	for worker := 0; worker < 2; worker++ {
		_, _, release, accepted := acquireAccessWorkerSession(identity, &generationLeaseConn{})
		if !accepted {
			t.Fatalf("new worker %d was rejected after generation replacement", worker)
		}
		newReleases = append(newReleases, release)
	}
	if _, _, _, accepted := acquireAccessWorkerSession(identity, &generationLeaseConn{}); accepted {
		t.Fatal("new generation exceeded the unchanged worker limit")
	}

	for _, release := range oldReleases {
		release()
	}
	for _, release := range newReleases {
		release()
	}
}

func TestSameTransportSessionCannotBeClaimedByAnotherDevice(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(3, 0)
	identity := accessIdentity{id: "pass:device", password: "secret"}
	oldConn := &generationLeaseConn{}
	_, first, releaseFirst, ok := acquireAccessWorkerSession(identity, oldConn)
	if !ok || !activateAccessSession(first, "device-one", "session-old-0001") {
		t.Fatal("initial session failed")
	}
	_, second, releaseSecond, ok := acquireAccessWorkerSession(identity, &generationLeaseConn{})
	if !ok {
		t.Fatal("second worker rejected")
	}
	if activateAccessSession(second, "device-two", "session-old-0001") {
		t.Fatal("another device claimed the same transport session")
	}
	if !activateAccessSession(second, "device-two", "session-new-0002") {
		t.Fatal("an authorized new generation did not replace the explicitly rebound device")
	}
	if !oldConn.deadlineSet.Load() {
		t.Fatal("the explicitly rebound device left its old transport alive")
	}
	releaseFirst()
	releaseSecond()
}

func TestGeneralServerRuntimeDefaultsAreUnrestricted(t *testing.T) {
	registry := newAccessRuntimeRegistry()
	if registry.maxWorkers != 0 {
		t.Fatalf("default worker limit = %d, want disabled", registry.maxWorkers)
	}
	if registry.clientMbps != 0 {
		t.Fatalf("default client speed limit = %v, want disabled", registry.clientMbps)
	}
}

func TestFiftyClientEighteenWorkerAcceptanceProfile(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(24, 50)

	releases := make([]func(), 0, 50*18)
	for client := 0; client < 50; client++ {
		identity := accessIdentity{
			id:       "pass:client-" + strconv.Itoa(client),
			password: "secret-" + strconv.Itoa(client),
		}
		for worker := 0; worker < 18; worker++ {
			_, release, ok := acquireAccessWorker(identity)
			if !ok {
				t.Fatalf("client %d worker %d was rejected", client, worker)
			}
			releases = append(releases, release)
		}
	}
	if len(releases) != 900 {
		t.Fatalf("expected 900 workers, got %d", len(releases))
	}
	for _, release := range releases {
		release()
	}
}

func TestLegacyNineWorkerClientRemainsAcceptedByExpandedServerLimit(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(24, 50)
	identity := accessIdentity{id: "pass:legacy-client", password: "secret"}

	releases := make([]func(), 0, 9)
	for worker := 0; worker < 9; worker++ {
		_, release, ok := acquireAccessWorker(identity)
		if !ok {
			t.Fatalf("legacy worker %d was rejected", worker)
		}
		releases = append(releases, release)
	}
	for _, release := range releases {
		release()
	}
}

func TestUnlimitedWorkerPolicyDoesNotRestrictGeneralServer(t *testing.T) {
	previous := accessRuntimes
	accessRuntimes = newAccessRuntimeRegistry()
	t.Cleanup(func() { accessRuntimes = previous })
	configureAccessRuntime(0, 50)

	identity := accessIdentity{id: "pass:general", password: "secret-general"}
	releases := make([]func(), 0, 256)
	for worker := 0; worker < 256; worker++ {
		_, release, ok := acquireAccessWorker(identity)
		if !ok {
			t.Fatalf("general server rejected worker %d with disabled limit", worker)
		}
		releases = append(releases, release)
	}
	for _, release := range releases {
		release()
	}
}

func TestTokenBucketWaitHonorsContext(t *testing.T) {
	bucket := newTokenBucket(1, 1)
	if !bucket.allow(1) {
		t.Fatal("initial burst was unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := bucket.wait(ctx, 1); err == nil {
		t.Fatal("expected context cancellation while waiting for bandwidth")
	}
}

func TestWireGuardHexToBase64(t *testing.T) {
	hexKey := strings.Repeat("01", 32)
	got, err := wireGuardHexToBase64(hexKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 32 || raw[0] != 1 || raw[31] != 1 {
		t.Fatalf("unexpected key conversion: %x", raw)
	}
}

func TestLinuxRuntimeReaders(t *testing.T) {
	cpu, err := readProcCPU()
	if err != nil || cpu.total == 0 {
		t.Fatalf("readProcCPU: %#v, %v", cpu, err)
	}
	memory, err := readProcMemoryPercent()
	if err != nil || memory < 0 || memory > 100 {
		t.Fatalf("readProcMemoryPercent: %.2f, %v", memory, err)
	}
	if _, err := readProcUDPDrops(); err != nil {
		t.Fatalf("readProcUDPDrops: %v", err)
	}
}

func TestParseGetConfRequestAndServerSessionSender(t *testing.T) {
	req, ok := parseGetConfRequest("GETCONF:9001|dev-123|secret|{\"name\":\"Phone\"}|session-token-123456|W1:2:3")
	if !ok {
		t.Fatal("parseGetConfRequest rejected valid GETCONF")
	}
	if req.clientPort != "9001" || req.deviceID != "dev-123" || req.password != "secret" || len(req.workerRef) != 1 {
		t.Fatalf("unexpected parsed request: %#v", req)
	}
	if _, ok := parseGetConfRequest("GETCONF:9001|dev|pass||session|badref"); ok {
		t.Fatal("parseGetConfRequest accepted invalid worker ref")
	}

	key, err := proto.DeriveWrapKey("secret")
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	sender := newServerSessionSender(serverConn, clientConn.LocalAddr(), key)
	if err := sender.sendControl([]byte("[Interface]\nPrivateKey=abc")); err != nil {
		t.Fatalf("sendControl: %v", err)
	}
	wgPkt := make([]byte, 64)
	wgPkt[0] = 4
	if err := sender.sendData(wgPkt); err != nil {
		t.Fatalf("sendData: %v", err)
	}

	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	plain := make([]byte, 2048)

	n, _, err := clientConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read control: %v", err)
	}
	m, err := proto.OpenControl(key, buf[:n], plain)
	if err != nil || string(plain[:m]) != "[Interface]\nPrivateKey=abc" {
		t.Fatalf("control mismatch: err=%v got=%q", err, plain[:m])
	}

	n, _, err = clientConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read data: %v", err)
	}
	m, err = proto.UnmaskData(key, buf[:n], plain)
	if err != nil || m != len(wgPkt) || !proto.IsWireGuardPacket(plain[:m]) {
		t.Fatalf("data mismatch: err=%v len=%d", err, m)
	}
}
