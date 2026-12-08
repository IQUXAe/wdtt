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

	sendHello := func() error {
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

	if err := sendHello(); err != nil {
		return err
	}

	stopRead := context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	defer stopRead()
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	overallDeadline := time.Now().Add(helloTimeout)
	nextRetry := time.Now().Add(helloRetryInterval)
	wireBuf := make([]byte, 2048)
	plainBuf := make([]byte, 2048)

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
			if ctx.Err() != nil {
				return fmt.Errorf("чтение ответа сервера: %w", ctx.Err())
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if !time.Now().Before(overallDeadline) {
					return fmt.Errorf("WRAP_AUTH_TIMEOUT: сервер не ответил на приветствие")
				}
				if sendErr := sendHello(); sendErr != nil {
					return sendErr
				}
				nextRetry = time.Now().Add(helloRetryInterval)
				continue
			}
			return fmt.Errorf("чтение ответа сервера: %w", err)
		}

		raw := wireBuf[:n]
		if !proto.IsControlPacket(raw) {
			continue
		}
		m, openErr := proto.OpenControl(obfsKey, raw, plainBuf)
		if openErr != nil {
			continue
		}
		if m == 1 && plainBuf[0] == proto.KeepaliveByte {
			continue
		}
		if bytes.Equal(plainBuf[:m], proto.HelloReplyOK) {
			return nil
		}
	}
}
