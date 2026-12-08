package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

type socksUDPFlow struct {
	connection net.Conn
	target     *net.UDPAddr
	lastUsed   time.Time
}

func prepareSocksUDPFlowSlot(flows map[string]*socksUDPFlow, now time.Time) {
	for key, flow := range flows {
		if now.Sub(flow.lastUsed) >= socksUDPFlowIdle {
			_ = flow.connection.Close()
			delete(flows, key)
		}
	}
	if len(flows) < socksMaxUDPFlows {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for key, flow := range flows {
		if oldestKey == "" || flow.lastUsed.Before(oldestTime) {
			oldestKey = key
			oldestTime = flow.lastUsed
		}
	}
	if oldestKey != "" {
		_ = flows[oldestKey].connection.Close()
		delete(flows, oldestKey)
	}
}

func (server *socks5Server) serveUDPAssociation(ctx context.Context, control net.Conn, request socksRequest) error {
	controlHost, _, err := net.SplitHostPort(control.RemoteAddr().String())
	if err != nil {
		_ = writeSocksReply(control, socksReplyFailure, nil)
		return err
	}
	requestedIP := net.ParseIP(request.host)
	if request.host != "" && request.host != "0.0.0.0" && requestedIP != nil && !requestedIP.Equal(net.ParseIP(controlHost)) {
		_ = writeSocksReply(control, socksReplyNotAllowed, nil)
		return fmt.Errorf("UDP ASSOCIATE запросил чужой адрес")
	}
	if request.host != "" && request.host != "0.0.0.0" && requestedIP == nil {
		_ = writeSocksReply(control, socksReplyNotAllowed, nil)
		return fmt.Errorf("UDP ASSOCIATE должен использовать адрес TCP-клиента")
	}

	relayIP := net.IPv4(127, 0, 0, 1)
	if server.access.listenIP.IsValid() {
		relayIP = net.IP(server.access.listenIP.AsSlice())
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: relayIP})
	if err != nil {
		_ = writeSocksReply(control, socksReplyFailure, nil)
		return err
	}
	defer relay.Close()
	if err := writeSocksReply(control, socksReplyOK, relay.LocalAddr()); err != nil {
		return err
	}

	associationCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		var one [1]byte
		_, _ = control.Read(one[:])
		cancel()
		_ = relay.Close()
	}()

	flows := make(map[string]*socksUDPFlow)
	defer func() {
		for _, flow := range flows {
			_ = flow.connection.Close()
		}
	}()
	buffer := make([]byte, socksMaxUDPDatagram)
	var clientAddress *net.UDPAddr
	lastActivity := time.Now()
	for {
		_ = relay.SetReadDeadline(time.Now().Add(socksUDPReadTick))
		size, source, err := relay.ReadFromUDP(buffer)
		if err != nil {
			if associationCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				if time.Since(lastActivity) >= socksUDPIdleTimeout {
					return nil
				}
				continue
			}
			return err
		}
		if !source.IP.Equal(net.ParseIP(controlHost)) {
			continue
		}
		if clientAddress == nil {
			if request.port != 0 && int(request.port) != source.Port {
				continue
			}
			clientAddress = source
		} else if !source.IP.Equal(clientAddress.IP) || source.Port != clientAddress.Port {
			continue
		}
		lastActivity = time.Now()
		target, payload, err := parseSocksUDPDatagram(buffer[:size])
		if err != nil {
			continue
		}
		resolved, err := server.resolveIPv4(associationCtx, target.host, target.port)
		if err != nil {
			continue
		}
		now := time.Now()
		flow := flows[resolved]
		if flow == nil {
			prepareSocksUDPFlowSlot(flows, now)
			connection, err := server.dialer.DialContext(associationCtx, "udp4", resolved)
			if err != nil {
				continue
			}
			udpTarget, err := net.ResolveUDPAddr("udp4", resolved)
			if err != nil {
				_ = connection.Close()
				continue
			}
			flow = &socksUDPFlow{connection: connection, target: udpTarget, lastUsed: now}
			flows[resolved] = flow
			go relaySocksUDPResponses(associationCtx, relay, clientAddress, flow)
		}
		flow.lastUsed = now
		_, _ = flow.connection.Write(payload)
	}
}

func parseSocksUDPDatagram(packet []byte) (socksRequest, []byte, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 {
		return socksRequest{}, nil, fmt.Errorf("некорректный UDP-заголовок SOCKS5")
	}
	if packet[2] != 0 {
		return socksRequest{}, nil, fmt.Errorf("фрагментация UDP SOCKS5 не поддерживается")
	}
	reader := bytes.NewReader(packet[4:])
	host, err := readSocksHost(reader, packet[3])
	if err != nil {
		return socksRequest{}, nil, err
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(reader, portBytes[:]); err != nil {
		return socksRequest{}, nil, err
	}
	payload, err := io.ReadAll(reader)
	if err != nil || len(payload) == 0 {
		return socksRequest{}, nil, fmt.Errorf("пустая UDP-датаграмма SOCKS5")
	}
	return socksRequest{host: host, port: binary.BigEndian.Uint16(portBytes[:])}, payload, nil
}

func relaySocksUDPResponses(ctx context.Context, relay *net.UDPConn, client *net.UDPAddr, flow *socksUDPFlow) {
	buffer := make([]byte, socksMaxUDPDatagram)
	for {
		_ = flow.connection.SetReadDeadline(time.Now().Add(socksUDPReadTick))
		size, err := flow.connection.Read(buffer)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			return
		}
		packet, err := buildSocksUDPDatagram(flow.target, buffer[:size])
		if err == nil {
			_, _ = relay.WriteToUDP(packet, client)
		}
	}
}

func buildSocksUDPDatagram(address *net.UDPAddr, payload []byte) ([]byte, error) {
	ip := address.IP.To4()
	if ip == nil || address.Port < 1 || address.Port > 65535 {
		return nil, fmt.Errorf("ответ SOCKS5 не является IPv4 UDP")
	}
	packet := make([]byte, 10+len(payload))
	packet[3] = socksAddressIPv4
	copy(packet[4:8], ip)
	binary.BigEndian.PutUint16(packet[8:10], uint16(address.Port))
	copy(packet[10:], payload)
	return packet, nil
}
