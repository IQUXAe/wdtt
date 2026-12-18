package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"cake-net/proto"
)

const (
	helloTimeout       = 8 * time.Second
	helloRetryInterval = 1500 * time.Millisecond
)

func writeHelloControlPacket(conn net.PacketConn, peer net.Addr, obfsKey, payload []byte, ctrlCfg *proto.ControlConfig) error {
	wire, err := proto.SealControl(nil, obfsKey, payload, ctrlCfg)
	if err != nil {
		return fmt.Errorf("шифрование приветствия: %w", err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return fmt.Errorf("дедлайн отправки приветствия: %w", err)
	}
	_, err = conn.WriteTo(wire, peer)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("отправка приветствия: %w", err)
	}
	return nil
}

// AuthenticateSession performs the 1-RTT Cake X25519+PSK handshake for one
// worker slot and derives single-pass AEAD SessionKeys.
func AuthenticateSession(
	ctx context.Context,
	conn net.PacketConn,
	peer net.Addr,
	obfsKey []byte,
	profile proto.ClientProfile,
	sessionID string,
	slot uint16,
	attempt uint64,
) (proto.SessionKeys, error) {
	clientPriv, err := proto.ValidateX25519Key(profile.ClientPrivateKey)
	if err != nil {
		return proto.SessionKeys{}, fmt.Errorf("FATAL_AUTH: некорректный client_private_key: %w", err)
	}
	defer proto.ZeroBytes(clientPriv)
	serverPub, err := proto.ValidateX25519Key(profile.ServerPublicKey)
	if err != nil {
		return proto.SessionKeys{}, fmt.Errorf("FATAL_AUTH: некорректный server_public_key: %w", err)
	}
	ephPriv, ephPub, err := proto.GenerateRawX25519KeyPair()
	if err != nil {
		return proto.SessionKeys{}, fmt.Errorf("FATAL_TRANSPORT: %w", err)
	}
	defer proto.ZeroBytes(ephPriv[:])

	payload, err := proto.FormatClientHello(
		sessionID, slot, attempt,
		clientPriv, serverPub, ephPub[:],
		proto.PreferredCipherCaps(),
	)
	if err != nil {
		return proto.SessionKeys{}, fmt.Errorf("FATAL_TRANSPORT: %w", err)
	}

	ctrlCfg := proto.NewControlConfig()
	if err := writeHelloControlPacket(conn, peer, obfsKey, payload, ctrlCfg); err != nil {
		return proto.SessionKeys{}, err
	}
	stopRead := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stopRead()
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	overallDeadline := time.Now().Add(helloTimeout)
	nextRetry := time.Now().Add(helloRetryInterval)
	wireBuf, plainBuf := make([]byte, proto.DefaultPacketBufSize), make([]byte, proto.DefaultPacketBufSize)
	for {
		if err := ctx.Err(); err != nil {
			return proto.SessionKeys{}, fmt.Errorf("отмена ожидания ответа сервера: %w", err)
		}
		now := time.Now()
		if !now.Before(overallDeadline) {
			return proto.SessionKeys{}, fmt.Errorf("WRAP_AUTH_TIMEOUT: сервер не ответил на приветствие")
		}
		readDeadline := nextRetry
		if overallDeadline.Before(readDeadline) {
			readDeadline = overallDeadline
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return proto.SessionKeys{}, fmt.Errorf("установка дедлайна: %w", err)
		}
		n, _, err := conn.ReadFrom(wireBuf)
		if err != nil {
			if retryErr := handleHelloReadError(ctx, err, overallDeadline); retryErr == nil {
				if sendErr := writeHelloControlPacket(conn, peer, obfsKey, payload, ctrlCfg); sendErr != nil {
					return proto.SessionKeys{}, sendErr
				}
				nextRetry = time.Now().Add(helloRetryInterval)
				continue
			} else {
				return proto.SessionKeys{}, retryErr
			}
		}
		if suite, srvEphPub, ok := parseServerHelloReply(obfsKey, wireBuf[:n], plainBuf); ok {
			keys, err := proto.DeriveClientSession(
				suite, clientPriv, ephPriv[:], serverPub, srvEphPub, obfsKey, sessionID,
			)
			if err != nil {
				return proto.SessionKeys{}, fmt.Errorf("FATAL_AUTH: derive session: %w", err)
			}
			return keys, nil
		}
	}
}

func handleHelloReadError(ctx context.Context, err error, overallDeadline time.Time) error {
	if ctx.Err() != nil {
		return fmt.Errorf("чтение ответа сервера: %w", ctx.Err())
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		if !time.Now().Before(overallDeadline) {
			return fmt.Errorf("WRAP_AUTH_TIMEOUT: сервер не ответил на приветствие")
		}
		return nil
	}
	return fmt.Errorf("чтение ответа сервера: %w", err)
}

func parseServerHelloReply(obfsKey, raw, plainBuf []byte) (uint8, []byte, bool) {
	if !proto.IsControlPacket(raw) {
		return 0, nil, false
	}
	plain, err := proto.OpenControl(obfsKey, raw, plainBuf)
	if err != nil {
		return 0, nil, false
	}
	return proto.ParseServerHelloOK(plain)
}
