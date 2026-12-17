package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"

	"wdtt.local/proto"
)

const (
	helloTimeout       = 8 * time.Second
	helloRetryInterval = 1500 * time.Millisecond
)

func writeHelloControlPacket(conn net.PacketConn, peer net.Addr, obfsKey, payload []byte, obfsCfg *proto.ObfsConfig, obfsState *proto.ObfsState) error {
	wire, err := proto.SealControl(nil, obfsKey, payload, obfsCfg, obfsState)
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

// SendHello attaches this worker to its server-side multipath relay over an
// AEAD-authenticated RTP control packet and waits for HelloReplyOK.
func SendHello(
	ctx context.Context,
	conn net.PacketConn,
	peer net.Addr,
	obfsKey []byte,
	obfsCfg *proto.ObfsConfig,
	obfsState *proto.ObfsState,
	transportSession string,
	worker proto.Worker,
) error {
	payload, err := proto.FormatHello(transportSession, worker)
	if err != nil {
		return fmt.Errorf("FATAL_TRANSPORT: %w", err)
	}
	if err := writeHelloControlPacket(conn, peer, obfsKey, payload, obfsCfg, obfsState); err != nil {
		return err
	}
	stopRead := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stopRead()
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	overallDeadline := time.Now().Add(helloTimeout)
	nextRetry := time.Now().Add(helloRetryInterval)
	wireBuf, plainBuf := make([]byte, 2048), make([]byte, 2048)
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("отмена ожидания ответа сервера: %w", err)
		}
		now := time.Now()
		if !now.Before(overallDeadline) {
			return fmt.Errorf("WRAP_AUTH_TIMEOUT: сервер не ответил на приветствие")
		}
		readDeadline := nextRetry
		if overallDeadline.Before(readDeadline) {
			readDeadline = overallDeadline
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return fmt.Errorf("установка дедлайна: %w", err)
		}
		n, _, err := conn.ReadFrom(wireBuf)
		if err != nil {
			if retryErr := handleHelloReadError(ctx, err, overallDeadline); retryErr == nil {
				if sendErr := writeHelloControlPacket(conn, peer, obfsKey, payload, obfsCfg, obfsState); sendErr != nil {
					return sendErr
				}
				nextRetry = time.Now().Add(helloRetryInterval)
				continue
			} else {
				return retryErr
			}
		}
		if isHelloReplyOK(obfsKey, wireBuf[:n], plainBuf) {
			return nil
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

func isHelloReplyOK(obfsKey, raw, plainBuf []byte) bool {
	if !proto.IsControlPacket(raw) {
		return false
	}
	m, openErr := proto.OpenControl(obfsKey, raw, plainBuf)
	if openErr != nil || (m == 1 && plainBuf[0] == proto.KeepaliveByte) {
		return false
	}
	return bytes.Equal(plainBuf[:m], proto.HelloReplyOK)
}
