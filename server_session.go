package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wdtt.local/proto"
)

type serverSessionSender struct {
	conn      net.PacketConn
	remote    net.Addr
	key       []byte
	obfsCfg   *proto.ObfsConfig
	obfsWrite *proto.ObfsState

	mu  sync.Mutex
	buf []byte
}

func newServerSessionSender(conn net.PacketConn, remote net.Addr, key []byte) *serverSessionSender {
	return &serverSessionSender{
		conn:      conn,
		remote:    remote,
		key:       key,
		obfsCfg:   proto.NewObfsConfig(),
		obfsWrite: proto.NewObfsState(),
		buf:       make([]byte, 0, 2048),
	}
}

func (s *serverSessionSender) sendControl(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, err := proto.SealControl(s.buf[:0], s.key, payload, s.obfsCfg, s.obfsWrite)
	if err != nil {
		return err
	}
	s.buf = wire[:0]
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = s.conn.WriteTo(wire, s.remote)
	_ = s.conn.SetWriteDeadline(time.Time{})
	return err
}

func (s *serverSessionSender) sendData(wgPacket []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, err := proto.MaskData(s.buf[:0], s.key, wgPacket, s.obfsCfg, s.obfsWrite)
	if err != nil {
		return err
	}
	s.buf = wire[:0]
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = s.conn.WriteTo(wire, s.remote)
	_ = s.conn.SetWriteDeadline(time.Time{})
	return err
}

func denyExpiredAccess(sender *serverSessionSender, identity accessIdentity, request string) {
	if sender == nil || !identity.valid() || identity.isMain {
		return
	}
	if !strings.HasPrefix(request, "GETCONF:") {
		return
	}
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(request, "GETCONF:")), "|")
	if len(parts) < 3 || parts[2] != identity.password {
		_ = sender.sendControl([]byte("DENIED:wrong_password"))
		return
	}
	_ = sender.sendControl([]byte("DENIED:expired"))
}

type parsedGetConf struct {
	clientPort       string
	deviceID         string
	password         string
	deviceInfo       deviceInfoPayload
	transportSession string
	workerRef        []proto.Worker
}

func parseGetConfRequest(raw string) (parsedGetConf, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "GETCONF:") {
		return parsedGetConf{}, false
	}
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(trimmed, "GETCONF:")), "|")
	req := parsedGetConf{
		clientPort: "9000",
		deviceID:   "unknown",
	}
	if len(parts) > 0 {
		req.clientPort = parts[0]
	}
	if len(parts) > 1 {
		req.deviceID = parts[1]
	}
	if len(parts) > 2 {
		req.password = parts[2]
	}
	if len(parts) > 3 {
		req.deviceInfo = parseDeviceInfoPayload(parts[3])
	}
	if len(parts) > 4 {
		req.transportSession = strings.TrimSpace(parts[4])
	}
	if len(parts) > 5 {
		ref, valid := proto.ParseWorker(parts[5])
		if !valid || req.transportSession == "" {
			return parsedGetConf{}, false
		}
		req.workerRef = append(req.workerRef, ref)
	}
	return req, true
}

func authorizeGetConf(req parsedGetConf, identity accessIdentity, remoteIP string, keys *wgKeys) (*ClientDevice, string, string, bool) {
	if req.password != identity.password {
		atomic.AddInt64(&handshakeFailures, 1)
		return nil, "DENIED:wrong_password", "", false
	}
	nowUnix := time.Now().Unix()

	dbMutex.Lock()
	defer dbMutex.Unlock()

	isMainPass := req.password != "" && req.password == db.MainPassword
	entry, isGenPass := db.Passwords[req.password]
	valid := isMainPass || (isGenPass && !isPasswordExpired(entry))

	if valid && isGenPass && entry.IsDeactivated {
		log.Printf("[WG] Отказ: пароль %s деактивирован, устройство %s", maskPassword(req.password), deviceLogRef(req.deviceID))
		return nil, "DENIED:deactivated", "", false
	}
	if valid && isGenPass && entry.DeviceID != "" && entry.DeviceID != req.deviceID {
		prevLen := len(entry.BindHistory)
		appendBindHistory(entry, BindHistoryEntry{
			DeviceID:   req.deviceID,
			DeviceName: deviceDisplayNameFromInfo(req.deviceID, req.deviceInfo),
			RemoteIP:   remoteIP,
			Country:    req.deviceInfo.Country,
			EventAt:    nowUnix,
			Status:     "denied_mismatch",
			Note:       "пароль уже привязан к другому устройству",
		})
		if err := saveDB(); err != nil {
			entry.BindHistory = entry.BindHistory[:prevLen]
		}
		log.Printf("[WG] Отказ: пароль %s уже привязан; сохранённое устройство %s, запрос %s",
			maskPassword(req.password), deviceLogRef(entry.DeviceID), deviceLogRef(req.deviceID))
		return nil, "DENIED:device_mismatch", "", false
	}
	if !valid {
		if isGenPass && isPasswordExpired(entry) {
			log.Printf("[WG] Отказ: пароль %s истёк, устройство %s", maskPassword(req.password), deviceLogRef(req.deviceID))
			return nil, "DENIED:expired", "", false
		}
		log.Printf("[WG] Отказ (неверный пароль), устройство %s", deviceLogRef(req.deviceID))
		return nil, "DENIED:wrong_password", "", false
	}

	newlyBound := false
	previousDeviceID := ""
	previousHistoryLength := 0
	previousAdminDeviceIDs := append([]string(nil), db.AdminProfile.DeviceIDs...)
	if entry != nil {
		previousDeviceID = entry.DeviceID
		previousHistoryLength = len(entry.BindHistory)
	}
	if isGenPass && entry.DeviceID == "" {
		entry.DeviceID = req.deviceID
		newlyBound = true
		log.Printf("[WG] Пароль %s привязан к устройству %s", maskPassword(req.password), deviceLogRef(req.deviceID))
	}
	if isMainPass {
		rememberAdminDeviceID(&db.AdminProfile, req.deviceID)
	}

	dev, exists := db.Devices[req.deviceID]
	var previousDevice ClientDevice
	if exists && dev != nil {
		previousDevice = *dev
	}
	if !exists {
		dev = &ClientDevice{DeviceID: req.deviceID, IP: getNextIP()}
		privB64, pubB64, keyErr := generateKeyPair()
		if keyErr == nil && dev.IP != "" {
			dev.PrivKey = privB64
			dev.PubKey = pubB64
			applyDeviceInfo(dev, req.deviceInfo, remoteIP, nowUnix)
			db.Devices[req.deviceID] = dev
			log.Printf("[WG] Новое устройство %s", deviceLogRef(req.deviceID))
		} else {
			dev = nil
		}
	} else {
		applyDeviceInfo(dev, req.deviceInfo, remoteIP, nowUnix)
	}
	if dev == nil {
		return nil, "NOCONF", "", false
	}
	if newlyBound {
		appendBindHistory(entry, BindHistoryEntry{
			DeviceID:   req.deviceID,
			DeviceName: deviceDisplayName(dev),
			DeviceIP:   dev.IP,
			RemoteIP:   dev.RemoteIP,
			Country:    dev.Country,
			BoundAt:    nowUnix,
			EventAt:    nowUnix,
			Status:     "active",
		})
	}
	if err := saveDB(); err != nil {
		if exists {
			*dev = previousDevice
		} else {
			delete(db.Devices, req.deviceID)
		}
		if entry != nil {
			entry.DeviceID = previousDeviceID
			entry.BindHistory = entry.BindHistory[:previousHistoryLength]
		}
		db.AdminProfile.DeviceIDs = previousAdminDeviceIDs
		return nil, "DENIED:server_storage", "", false
	}
	snapshot := *dev
	return &snapshot, "", buildClientConfig(keys.serverPublic, dev.PrivKey, dev.IP, req.clientPort), true
}

func authenticateInitialControl(ctx context.Context, clientConn net.PacketConn, remoteAddr net.Addr) ([]byte, accessIdentity, []byte, bool) {
	wireBuf := make([]byte, 4096)
	plainBuf := make([]byte, 4096)
	_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _, err := clientConn.ReadFrom(wireBuf)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, accessIdentity{}, nil, false
	}

	key, identity, m, err := serverWrapKeys.OpenControl(wireBuf[:n], plainBuf)
	if err != nil {
		failures := atomic.AddInt64(&handshakeFailures, 1)
		if failures <= 5 || failures%100 == 0 {
			log.Printf("[WRAP] Отказ: RTP AEAD auth failed from %s (%v)", remoteAddr, err)
		}
		return nil, accessIdentity{}, nil, false
	}
	return key, identity, append([]byte(nil), plainBuf[:m]...), true
}

func watchAccessExpiry(ctx context.Context, cancel context.CancelFunc, identity accessIdentity) {
	if _, limited := accessIdentityExpiryUnix(identity); !limited {
		return
	}
	go func() {
		for {
			expiresAt, stillLimited := accessIdentityExpiryUnix(identity)
			if !stillLimited {
				return
			}
			delay := max(time.Duration(0), time.Until(time.Unix(expiresAt, 0)))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return
			case <-timer.C:
			}
			if !accessIdentityIsActive(identity) {
				cancel()
				return
			}
		}
	}()
}

func handleConn(ctx context.Context, clientConn net.PacketConn, remoteAddr net.Addr, wgEndpoint string, wgDev wgDevice, keys *wgKeys) {
	atomic.AddInt64(&totalConns, 1)

	hctx, hcancel := context.WithTimeout(ctx, 20*time.Second)
	releaseHandshake, acquired := acquireHandshake(hctx)
	hcancel()
	if !acquired {
		return
	}

	wrapKey, identity, initialReq, ok := authenticateInitialControl(ctx, clientConn, remoteAddr)
	releaseHandshake()
	if !ok {
		return
	}
	defer proto.ZeroBytes(wrapKey)

	sender := newServerSessionSender(clientConn, remoteAddr, wrapKey)

	switch currentAccessIdentityState(identity) {
	case accessIdentityExpired:
		denyExpiredAccess(sender, identity, string(initialReq))
		return
	case accessIdentityActive:
	default:
		return
	}

	req, ok := parseGetConfRequest(string(initialReq))
	if !ok {
		return
	}

	connDevice, denial, configResponse, authorized := authorizeGetConf(req, identity, remoteIPFromAddr(remoteAddr), keys)
	if !authorized {
		if denial != "" {
			_ = sender.sendControl([]byte(denial))
		}
		return
	}

	var runtimeLease *accessRuntime
	var workerLease *accessWorkerLease
	var releaseWorker func()
	if req.transportSession != "" {
		runtimeLease, workerLease, releaseWorker, ok = acquireAccessWorkerForSession(
			identity, clientConn, req.deviceID, req.transportSession, req.workerRef...,
		)
	} else {
		runtimeLease, workerLease, releaseWorker, ok = acquireAccessWorkerSession(identity, clientConn)
	}
	if !ok {
		if maxWorkers := configuredAccessWorkerLimit(); maxWorkers > 0 {
			_ = sender.sendControl([]byte(fmt.Sprintf("POLICY:max_workers=%d", maxWorkers)))
		}
		return
	}
	defer releaseWorker()

	if err := sender.sendControl([]byte(configResponse)); err != nil {
		return
	}

	atomic.AddInt32(&activeConns, 1)
	defer atomic.AddInt32(&activeConns, -1)

	relay, relayAttachment, relayErr := acquireDeviceWGRelay(connDevice.DeviceID, wgEndpoint)
	if relayErr != nil {
		return
	}
	defer relay.release(relayAttachment)

	if !accessIdentityIsActive(identity) {
		return
	}
	if workerLease != nil {
		relayAttachment.lease.Store(workerLease)
	}
	upsertPeerInWG(wgDev, connDevice)

	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	if relayAttachment.queue != nil {
		go relayAttachment.queue.Run(pctx, "server_downlink", "standard")
	}
	watchAccessExpiry(pctx, pcancel, identity)
	context.AfterFunc(pctx, func() { _ = clientConn.SetDeadline(time.Now()) })

	var proxyWg sync.WaitGroup
	proxyWg.Add(2)
	go relayClientToWG(pctx, pcancel, &proxyWg, clientConn, sender, wrapKey, identity, runtimeLease, relay, relayAttachment, initialReq, configResponse)
	go relayWGToClient(pctx, pcancel, &proxyWg, sender, identity, runtimeLease, relayAttachment)
	proxyWg.Wait()
}

func relayClientToWG(
	pctx context.Context,
	pcancel context.CancelFunc,
	proxyWg *sync.WaitGroup,
	clientConn net.PacketConn,
	sender *serverSessionSender,
	wrapKey []byte,
	identity accessIdentity,
	runtimeLease *accessRuntime,
	relay *deviceWGRelay,
	relayAttachment *deviceWGAttachment,
	initialReq []byte,
	configResponse string,
) {
	defer proxyWg.Done()
	defer pcancel()
	wireBuf := getBuf()
	plainBuf := getBuf()
	defer putBuf(wireBuf)
	defer putBuf(plainBuf)

	lastAccessCheck := time.Now()
	for {
		if pctx.Err() != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(clientIdleTimeout))
		nn, _, err := clientConn.ReadFrom(*wireBuf)
		if err != nil {
			return
		}
		raw := (*wireBuf)[:nn]
		if proto.IsControlPacket(raw) {
			m, openErr := proto.OpenControl(wrapKey, raw, *plainBuf)
			if openErr != nil {
				continue
			}
			ctrl := (*plainBuf)[:m]
			switch {
			case len(ctrl) == 1 && ctrl[0] == proto.KeepaliveByte:
				if err := sender.sendControl([]byte{proto.KeepaliveByte}); err != nil {
					return
				}
			case bytes.Equal(ctrl, initialReq):
				if err := sender.sendControl([]byte(configResponse)); err != nil {
					return
				}
			case bytes.HasPrefix(ctrl, []byte("GETCONF:")):
				return
			}
			continue
		}

		m, unmaskErr := proto.UnmaskData(wrapKey, raw, *plainBuf)
		if unmaskErr != nil || !proto.IsWireGuardPacket((*plainBuf)[:m]) {
			continue
		}
		if relayAttachment.queue != nil {
			relayAttachment.queue.Received.Add(uint64(m))
		}
		if time.Since(lastAccessCheck) >= 5*time.Second {
			if !accessIdentityIsActive(identity) {
				return
			}
			lastAccessCheck = time.Now()
		}
		if err := runtimeLease.upload.wait(pctx, m); err != nil {
			return
		}
		if err := relay.writeFrom(relayAttachment, (*plainBuf)[:m]); err != nil {
			return
		}
		atomic.AddInt64(&totalBytesFromClient, int64(m))
		recordAccessTraffic(runtimeLease, 0, int64(m))
	}
}

func relayWGToClient(
	pctx context.Context,
	pcancel context.CancelFunc,
	proxyWg *sync.WaitGroup,
	sender *serverSessionSender,
	identity accessIdentity,
	runtimeLease *accessRuntime,
	relayAttachment *deviceWGAttachment,
) {
	defer proxyWg.Done()
	defer pcancel()
	lastAccessCheck := time.Now()
	for {
		if pctx.Err() != nil {
			return
		}
		packet, ok := relayAttachment.takeData(pctx)
		if !ok {
			return
		}
		nn := len(packet)
		if time.Since(lastAccessCheck) >= 5*time.Second {
			if !accessIdentityIsActive(identity) {
				return
			}
			lastAccessCheck = time.Now()
		}
		if err := runtimeLease.download.wait(pctx, nn); err != nil {
			return
		}
		writeStarted := time.Now()
		err := sender.sendData(packet)
		if relayAttachment.queue != nil {
			relayAttachment.queue.NoteWrite(writeStarted, nn, err)
		}
		if err != nil {
			return
		}
		atomic.AddInt64(&totalBytesToClient, int64(nn))
		recordAccessTraffic(runtimeLease, int64(nn), 0)
	}
}
