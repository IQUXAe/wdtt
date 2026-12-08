package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"wdtt.local/proto"
)

const (
	getConfTimeout       = 8 * time.Second
	getConfRetryInterval = 1500 * time.Millisecond
)

type workerPolicyLimitError struct {
	maxWorkers int
}

func (e *workerPolicyLimitError) Error() string {
	return fmt.Sprintf("WORKER_POLICY_LIMIT:%d", e.maxWorkers)
}

func workerPolicyLimit(err error) (int, bool) {
	var policyError *workerPolicyLimitError
	if !errors.As(err, &policyError) {
		return 0, false
	}
	return policyError.maxWorkers, true
}

func shouldRetryWorkerPolicy(maxWorkers, requestedWorkers int) bool {
	return requestedWorkers > 0 && maxWorkers >= requestedWorkers
}

func parseConfigResponse(resp string) (string, error) {
	if resp == "NOCONF" {
		return "", nil
	}

	if strings.HasPrefix(resp, "POLICY:max_workers=") {
		value := strings.TrimSpace(strings.TrimPrefix(resp, "POLICY:max_workers="))
		maxWorkers, err := strconv.Atoi(value)
		if err != nil || maxWorkers < 1 || maxWorkers > 128 {
			return "", fmt.Errorf("некорректная политика мощности сервера")
		}
		return "", &workerPolicyLimitError{maxWorkers: maxWorkers}
	}

	if strings.HasPrefix(resp, "DENIED:") {
		reason := strings.TrimPrefix(resp, "DENIED:")
		reportPlatformServerRejection(reason)
		switch reason {
		case "wrong_password":
			return "", fmt.Errorf("FATAL_AUTH: неверный пароль подключения")
		case "expired":
			return "", fmt.Errorf("FATAL_AUTH: срок действия пароля истёк")
		case "device_mismatch":
			return "", fmt.Errorf("FATAL_AUTH: пароль привязан к другому устройству")
		default:
			return "", fmt.Errorf("FATAL_AUTH: доступ запрещён (%s)", reason)
		}
	}
	return resp, nil
}

func buildGetConfPayload(localPort, deviceID, password, deviceInfo, transportSession string, worker ...proto.Worker) string {
	payload := fmt.Sprintf("GETCONF:%s|%s|%s", localPort, deviceID, password)
	safeDeviceInfo := strings.ReplaceAll(strings.TrimSpace(deviceInfo), "|", " ")
	safeTransportSession := normalizeTransportSession(transportSession)
	if safeDeviceInfo != "" || safeTransportSession != "" {
		payload += "|" + safeDeviceInfo
	}
	if safeTransportSession != "" {
		payload += "|" + safeTransportSession
		if len(worker) > 0 && worker[0].Valid() {
			payload += "|" + worker[0].String()
		}
	}
	return payload
}

// RequestConfig requests WireGuard config over AEAD-authenticated RTP control packets.
func RequestConfig(
	ctx context.Context,
	conn net.PacketConn,
	peer net.Addr,
	wrapKey []byte,
	obfsCfg *proto.ObfsConfig,
	obfsState *proto.ObfsState,
	localPort, deviceID, password, deviceInfo, transportSession string,
	worker ...proto.Worker,
) (string, error) {
	payload := []byte(buildGetConfPayload(localPort, deviceID, password, deviceInfo, transportSession, worker...))

	sendRequest := func() error {
		wire, err := proto.SealControl(nil, wrapKey, payload, obfsCfg, obfsState)
		if err != nil {
			return fmt.Errorf("шифрование GETCONF: %w", err)
		}
		if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return fmt.Errorf("дедлайн отправки GETCONF: %w", err)
		}
		_, err = conn.WriteTo(wire, peer)
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			return fmt.Errorf("отправка GETCONF: %w", err)
		}
		return nil
	}

	if err := sendRequest(); err != nil {
		return "", err
	}

	stopRead := context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	defer stopRead()
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	overallDeadline := time.Now().Add(getConfTimeout)
	nextRetry := time.Now().Add(getConfRetryInterval)
	wireBuf := make([]byte, 4096)
	plainBuf := make([]byte, 4096)

	for {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("отмена ожидания конфига: %w", err)
		}
		now := time.Now()
		if !now.Before(overallDeadline) {
			return "", fmt.Errorf("WRAP_AUTH_TIMEOUT: сервер не ответил на GETCONF")
		}
		readDeadline := nextRetry
		if overallDeadline.Before(readDeadline) {
			readDeadline = overallDeadline
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return "", fmt.Errorf("установка дедлайна: %w", err)
		}

		n, _, err := conn.ReadFrom(wireBuf)
		if err != nil {
			if ctx.Err() != nil {
				return "", fmt.Errorf("чтение ответа конфига: %w", ctx.Err())
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if !time.Now().Before(overallDeadline) {
					return "", fmt.Errorf("WRAP_AUTH_TIMEOUT: сервер не ответил на GETCONF")
				}
				if sendErr := sendRequest(); sendErr != nil {
					return "", sendErr
				}
				nextRetry = time.Now().Add(getConfRetryInterval)
				continue
			}
			return "", fmt.Errorf("чтение ответа конфига: %w", err)
		}

		raw := wireBuf[:n]
		if !proto.IsControlPacket(raw) {
			continue
		}
		m, openErr := proto.OpenControl(wrapKey, raw, plainBuf)
		if openErr != nil {
			continue
		}
		if m == 1 && plainBuf[0] == proto.KeepaliveByte {
			continue
		}
		return parseConfigResponse(string(plainBuf[:m]))
	}
}
