package main

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wdtt.local/proto"
)

type deadlineSetter interface {
	SetDeadline(time.Time) error
	Close() error
}

type accessIdentity struct {
	id       string
	password string
	isMain   bool
}

func (i accessIdentity) valid() bool {
	return i.id != "" && i.password != ""
}

type accessRuntime struct {
	identity       accessIdentity
	activeWorkers  int
	everConnected  bool
	disconnectedAt time.Time
	currentDevice  string
	currentSession string
	workerAttempts map[uint32]uint64
	workers        map[*accessWorkerLease]struct{}
	upload         *tokenBucket
	download       *tokenBucket
	pendingDown    atomic.Int64
	pendingUp      atomic.Int64
}

type accessWorkerLease struct {
	worker     proto.Worker
	retired    atomic.Bool
	runtime    *accessRuntime
	connection deadlineSetter
	session    string
}

type accessRuntimeRegistry struct {
	mu         sync.Mutex
	items      map[string]*accessRuntime
	maxWorkers int
	clientMbps float64
}

func newAccessRuntimeRegistry() *accessRuntimeRegistry {
	return &accessRuntimeRegistry{
		items:      make(map[string]*accessRuntime),
		maxWorkers: defaultMaxWorkersPerAccess,
		clientMbps: defaultClientMbps,
	}
}

var accessRuntimes = newAccessRuntimeRegistry()

func configureAccessRuntime(maxWorkers int, clientMbps float64) {
	if maxWorkers < 0 {
		maxWorkers = 0
	}
	if clientMbps < 0 {
		clientMbps = 0
	}
	accessRuntimes.mu.Lock()
	accessRuntimes.maxWorkers = maxWorkers
	accessRuntimes.clientMbps = clientMbps
	accessRuntimes.mu.Unlock()
}

func configuredAccessWorkerLimit() int {
	maxWorkers, _ := configuredAccessRuntimeLimits()
	return maxWorkers
}

func configuredAccessRuntimeLimits() (int, float64) {
	accessRuntimes.mu.Lock()
	defer accessRuntimes.mu.Unlock()
	return accessRuntimes.maxWorkers, accessRuntimes.clientMbps
}

func (r *accessRuntimeRegistry) getOrCreateLocked(identity accessIdentity) *accessRuntime {
	if item := r.items[identity.id]; item != nil {
		return item
	}
	bytesPerSecond := r.clientMbps * 1_000_000 / 8
	burst := bytesPerSecond / 4
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	if burst > 2*1024*1024 {
		burst = 2 * 1024 * 1024
	}
	item := &accessRuntime{
		identity: identity,
		workers:  make(map[*accessWorkerLease]struct{}),
		upload:   newTokenBucket(bytesPerSecond, burst),
		download: newTokenBucket(bytesPerSecond, burst),
	}
	r.items[identity.id] = item
	return item
}

func acquireAccessWorker(identity accessIdentity) (*accessRuntime, func(), bool) {
	runtime, _, release, ok := acquireAccessWorkerSession(identity, nil)
	return runtime, release, ok
}

func acquireAccessWorkerSession(
	identity accessIdentity,
	connection deadlineSetter,
) (*accessRuntime, *accessWorkerLease, func(), bool) {
	if !identity.valid() {
		return nil, nil, func() {}, false
	}
	accessRuntimes.mu.Lock()
	item := accessRuntimes.getOrCreateLocked(identity)
	activeForCurrentSession := item.activeWorkers
	if item.currentSession != "" {
		activeForCurrentSession = 0
		for worker := range item.workers {
			if worker.session == item.currentSession && !worker.retired.Load() {
				activeForCurrentSession++
			}
		}
	}
	if !identity.isMain && accessRuntimes.maxWorkers > 0 && activeForCurrentSession >= accessRuntimes.maxWorkers {
		accessRuntimes.mu.Unlock()
		atomic.AddInt64(&workerLimitRejections, 1)
		return nil, nil, func() {}, false
	}
	lease := &accessWorkerLease{
		runtime:    item,
		connection: connection,
		session:    item.currentSession,
	}
	item.workers[lease] = struct{}{}
	if item.activeWorkers == 0 && item.everConnected && !item.disconnectedAt.IsZero() {
		atomic.AddInt64(&reconnectCount, 1)
	}
	item.activeWorkers++
	item.everConnected = true
	item.disconnectedAt = time.Time{}
	accessRuntimes.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			accessRuntimes.mu.Lock()
			delete(item.workers, lease)
			if item.activeWorkers > 0 {
				item.activeWorkers--
			}
			if item.activeWorkers == 0 {
				item.disconnectedAt = time.Now()
			}
			accessRuntimes.mu.Unlock()
		})
	}
	return item, lease, release, true
}

// acquireAccessWorkerForSession admits an already authenticated GETCONF connection
// directly into its transport generation. A genuinely new generation replaces stale
// leases atomically before the worker limit is checked, so old UDP sessions cannot
// prevent the control connection from registering the replacement.
func acquireAccessWorkerForSession(
	identity accessIdentity,
	connection deadlineSetter,
	deviceID, session string,
	workerRef ...proto.Worker,
) (*accessRuntime, *accessWorkerLease, func(), bool) {
	deviceID = strings.TrimSpace(deviceID)
	session = strings.TrimSpace(session)
	if !identity.valid() || deviceID == "" || !validTransportSession(session) {
		return nil, nil, func() {}, false
	}

	staleConnections := make([]deadlineSetter, 0)
	var ref proto.Worker
	if len(workerRef) > 0 {
		ref = workerRef[0]
		if !ref.Valid() {
			return nil, nil, func() {}, false
		}
	}
	accessRuntimes.mu.Lock()
	item := accessRuntimes.getOrCreateLocked(identity)
	switch {
	case item.currentSession == "":
		item.workerAttempts = make(map[uint32]uint64)
		item.currentDevice = deviceID
		item.currentSession = session
		for worker := range item.workers {
			worker.session = session
		}
	case item.currentSession == session:
		if item.currentDevice != "" && item.currentDevice != deviceID {
			accessRuntimes.mu.Unlock()
			return nil, nil, func() {}, false
		}
		item.currentDevice = deviceID
	default:
		// The caller invokes this only after the persistent password/device binding
		// has authorized deviceID.
		item.currentDevice = deviceID
		item.currentSession = session
		item.workerAttempts = make(map[uint32]uint64)
		for worker := range item.workers {
			if worker.session == session {
				continue
			}
			worker.retired.Store(true)
			if worker.connection != nil {
				staleConnections = append(staleConnections, worker.connection)
			}
		}
	}
	if ref.Valid() && item.workerAttempts[ref.Slot] >= ref.Attempt {
		accessRuntimes.mu.Unlock()
		return nil, nil, func() {}, false
	}

	activeForSession := 0
	var replaced *accessWorkerLease
	for worker := range item.workers {
		if worker.session == session && !worker.retired.Load() {
			if ref.Valid() && worker.worker.Slot == ref.Slot {
				replaced = worker
				continue
			}
			activeForSession++
		}
	}
	if !identity.isMain && accessRuntimes.maxWorkers > 0 && activeForSession >= accessRuntimes.maxWorkers {
		accessRuntimes.mu.Unlock()
		atomic.AddInt64(&workerLimitRejections, 1)
		return nil, nil, func() {}, false
	}
	if replaced != nil {
		replaced.retired.Store(true)
		if replaced.connection != nil {
			staleConnections = append(staleConnections, replaced.connection)
		}
	}
	if ref.Valid() {
		if item.workerAttempts == nil {
			item.workerAttempts = make(map[uint32]uint64)
		}
		item.workerAttempts[ref.Slot] = ref.Attempt
	}

	lease := &accessWorkerLease{
		worker:     ref,
		runtime:    item,
		connection: connection,
		session:    session,
	}
	item.workers[lease] = struct{}{}
	if item.activeWorkers == 0 && item.everConnected && !item.disconnectedAt.IsZero() {
		atomic.AddInt64(&reconnectCount, 1)
	}
	item.activeWorkers++
	item.everConnected = true
	item.disconnectedAt = time.Time{}
	accessRuntimes.mu.Unlock()

	for _, staleConnection := range staleConnections {
		_ = staleConnection.SetDeadline(time.Now())
		_ = staleConnection.Close()
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			accessRuntimes.mu.Lock()
			delete(item.workers, lease)
			if item.activeWorkers > 0 {
				item.activeWorkers--
			}
			if item.activeWorkers == 0 {
				item.disconnectedAt = time.Now()
			}
			accessRuntimes.mu.Unlock()
		})
	}
	return item, lease, release, true
}

// activateAccessSession moves an authenticated device to a new transport generation.
// Workers from the preceding network are closed and stop consuming the current generation's
// quota immediately, even when their UDP sockets would otherwise linger until the idle timeout.
func activateAccessSession(lease *accessWorkerLease, deviceID, session string) bool {
	deviceID = strings.TrimSpace(deviceID)
	session = strings.TrimSpace(session)
	if lease == nil || lease.runtime == nil || deviceID == "" || !validTransportSession(session) {
		return false
	}

	item := lease.runtime
	staleConnections := make([]deadlineSetter, 0)
	accessRuntimes.mu.Lock()
	if _, exists := item.workers[lease]; !exists {
		accessRuntimes.mu.Unlock()
		return false
	}
	switch {
	case item.currentSession == "":
		item.currentDevice = deviceID
		item.currentSession = session
		for worker := range item.workers {
			worker.session = session
		}
	case item.currentSession == session:
		if item.currentDevice != "" && item.currentDevice != deviceID {
			accessRuntimes.mu.Unlock()
			return false
		}
		item.currentDevice = deviceID
		lease.session = session
	default:
		// handleConn calls this only after the persistent access binding has
		// authorized deviceID. A changed device therefore means an explicit
		// server-side rebind; close any sessions left by the previous device too.
		item.currentDevice = deviceID
		item.currentSession = session
		lease.session = session
		for worker := range item.workers {
			if worker == lease || worker.session == session {
				continue
			}
			if worker.connection != nil {
				staleConnections = append(staleConnections, worker.connection)
			}
		}
	}
	accessRuntimes.mu.Unlock()

	for _, connection := range staleConnections {
		_ = connection.SetDeadline(time.Now())
	}
	return true
}

func validTransportSession(value string) bool {
	if len(value) < 16 || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func recordAccessTraffic(runtime *accessRuntime, downBytes, upBytes int64) {
	if runtime == nil {
		return
	}
	if downBytes > 0 {
		runtime.pendingDown.Add(downBytes)
	}
	if upBytes > 0 {
		runtime.pendingUp.Add(upBytes)
	}
}

func flushAccessTraffic() {
	accessRuntimes.mu.Lock()
	items := make([]*accessRuntime, 0, len(accessRuntimes.items))
	for _, item := range accessRuntimes.items {
		items = append(items, item)
	}
	accessRuntimes.mu.Unlock()

	dbMutex.Lock()
	defer dbMutex.Unlock()
	for _, item := range items {
		down := item.pendingDown.Swap(0)
		up := item.pendingUp.Swap(0)
		if down == 0 && up == 0 {
			continue
		}
		_ = addTrafficLocked(item.identity.password, item.identity.isMain, down, up)
	}
}

type accessIdentityState uint8

const (
	accessIdentityUnknown accessIdentityState = iota
	accessIdentityActive
	accessIdentityExpired
	accessIdentityDeactivated
)

func currentAccessIdentityState(identity accessIdentity) accessIdentityState {
	if !identity.valid() {
		return accessIdentityUnknown
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	if identity.isMain {
		if db.MainPassword != "" && db.MainPassword == identity.password {
			return accessIdentityActive
		}
		return accessIdentityUnknown
	}
	entry, ok := db.Passwords[identity.password]
	if !ok || entry == nil {
		return accessIdentityUnknown
	}
	if isPasswordExpired(entry) {
		return accessIdentityExpired
	}
	if entry.IsDeactivated {
		return accessIdentityDeactivated
	}
	return accessIdentityActive
}

func accessIdentityExpiryUnix(identity accessIdentity) (int64, bool) {
	if !identity.valid() || identity.isMain {
		return 0, false
	}
	dbMutex.Lock()
	defer dbMutex.Unlock()
	entry, ok := db.Passwords[identity.password]
	if !ok || entry == nil || entry.ExpiresAt <= 0 {
		return 0, false
	}
	return entry.ExpiresAt, true
}

func accessIdentityIsActive(identity accessIdentity) bool {
	return currentAccessIdentityState(identity) == accessIdentityActive
}
