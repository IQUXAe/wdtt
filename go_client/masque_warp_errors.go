package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

func formatWarpRetryError(diagnosis error, serverRelayAttempt, fragmentedTLSAttempt bool) error {
	if serverRelayAttempt {
		return diagnosis
	}
	if fragmentedTLSAttempt {
		detail := strings.TrimPrefix(diagnosis.Error(), "WARP API: ")
		return fmt.Errorf("WARP API: резерв TLS 1.2/HTTP 1.1 с разделённым ClientHello не сработал: %s", detail)
	}
	return diagnosis
}

func warpAPIRelayNetworkError(err error, phase warpAPIRequestPhase) error {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	var certificateErr x509.UnknownAuthorityError
	if errors.As(err, &certificateErr) {
		return errors.New("WARP API: выход через сервер профиля получил недоверенный сертификат Cloudflare; регистрация остановлена")
	}
	if strings.Contains(strings.ToLower(err.Error()), "tls handshake timeout") || phase == warpAPIPhaseTLS {
		return fmt.Errorf("WARP API: выход через сервер профиля установлен, но TLS-рукопожатие Cloudflare не завершилось за %d с", int(warpAPITLSTimeout/time.Second))
	}
	if phase == warpAPIPhaseResponse {
		return fmt.Errorf("WARP API: HTTPS-запрос через сервер профиля отправлен, но Cloudflare не ответил за %d с", int(warpAPIHeaderTimeout/time.Second))
	}
	if phase == warpAPIPhaseTCP {
		return fmt.Errorf("WARP API: локальный SSH-выход не установил TCP-путь к Cloudflare за %d с", int(warpAPIDialTimeout/time.Second))
	}
	return fmt.Errorf("WARP API: выход через сервер профиля не сработал: %s", strings.TrimPrefix(warpAPINetworkError(err, phase).Error(), "WARP API: "))
}

func warpAPINetworkError(err error, phase warpAPIRequestPhase) error {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	detail := strings.Join(strings.Fields(err.Error()), " ")
	lowerDetail := strings.ToLower(detail)
	if strings.Contains(lowerDetail, "tls handshake timeout") {
		return fmt.Errorf("WARP API: тайм-аут TLS-рукопожатия (%d с) после успешного TCP/443; Cloudflare не завершил установку защищённого HTTPS-соединения", int(warpAPITLSTimeout/time.Second))
	}
	if strings.Contains(lowerDetail, "timeout awaiting response headers") || strings.Contains(lowerDetail, "timeout awaiting response") {
		return fmt.Errorf("WARP API: HTTP-запрос отправлен, но Cloudflare не прислал заголовки ответа за %d с", int(warpAPIHeaderTimeout/time.Second))
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return warpAPITimeoutForPhase(phase)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		dnsDetail := strings.Join(strings.Fields(dnsErr.Err), " ")
		if dnsDetail == "" {
			dnsDetail = "адрес не найден"
		}
		return fmt.Errorf("WARP API: системный DNS Android не разрешил %s: %s", dnsErr.Name, dnsDetail)
	}
	var certificateErr x509.UnknownAuthorityError
	if errors.As(err, &certificateErr) {
		return errors.New("WARP API: сертификат TLS выпущен неизвестным центром сертификации")
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		return warpAPITimeoutForPhase(phase)
	}
	if len(detail) > 200 {
		detail = detail[:200]
	}
	return fmt.Errorf("WARP API: сетевая ошибка на фазе «%s»: %s", phase, detail)
}

func warpAPITimeoutForPhase(phase warpAPIRequestPhase) error {
	switch phase {
	case warpAPIPhaseDNS:
		return errors.New("WARP API: тайм-аут системного DNS Android при разрешении адреса Cloudflare")
	case warpAPIPhaseTCP:
		return fmt.Errorf("WARP API: тайм-аут подключения TCP/443 к Cloudflare (%d с) после ответа системного DNS Android", int(warpAPIDialTimeout/time.Second))
	case warpAPIPhaseTLS:
		return fmt.Errorf("WARP API: тайм-аут TLS-рукопожатия (%d с) после успешного TCP/443; Cloudflare не завершил установку защищённого HTTPS-соединения", int(warpAPITLSTimeout/time.Second))
	case warpAPIPhaseWrite:
		return errors.New("WARP API: тайм-аут при отправке HTTPS-запроса в Cloudflare")
	case warpAPIPhaseResponse:
		return fmt.Errorf("WARP API: HTTP-запрос отправлен, но Cloudflare не прислал ответ за %d с", int(warpAPIHeaderTimeout/time.Second))
	default:
		return errors.New("WARP API: превышено общее время ожидания HTTPS-запроса")
	}
}

func warpAPICanRetryBeforeWrite(err error) bool {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var certificateErr x509.UnknownAuthorityError
	if errors.As(err, &certificateErr) {
		return false
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && (networkErr.Timeout() || networkErr.Temporary())
}

func warpAPIIsTLSHandshakeTimeout(err error, phase warpAPIRequestPhase) bool {
	if phase != warpAPIPhaseTLS {
		return false
	}
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if strings.Contains(strings.ToLower(err.Error()), "tls handshake timeout") {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && networkErr.Timeout()
}

func warpAPIErrorMessage(status int, responseBody []byte) string {
	var payload struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	details := make([]string, 0, 2)
	if json.Unmarshal(responseBody, &payload) == nil {
		for _, item := range payload.Errors {
			message := strings.Join(strings.Fields(item.Message), " ")
			if len(message) > 160 {
				message = message[:160]
			}
			if item.Code != 0 && message != "" {
				details = append(details, fmt.Sprintf("code=%d %s", item.Code, message))
			} else if item.Code != 0 {
				details = append(details, fmt.Sprintf("code=%d", item.Code))
			} else if message != "" {
				details = append(details, message)
			}
			if len(details) == 2 {
				break
			}
		}
	}
	if len(details) == 0 {
		return fmt.Sprintf("WARP API HTTP %d", status)
	}
	return fmt.Sprintf("WARP API HTTP %d: %s", status, strings.Join(details, "; "))
}
