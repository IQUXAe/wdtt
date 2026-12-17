package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"
)

type warpRegistrationRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FCMToken  string `json:"fcm_token"`
	TOS       string `json:"tos"`
	Model     string `json:"model"`
	Serial    string `json:"serial_number"`
	OSVersion string `json:"os_version"`
	KeyType   string `json:"key_type"`
	TunType   string `json:"tunnel_type"`
	Locale    string `json:"locale"`
}

type warpEnrollRequest struct {
	Key     string `json:"key"`
	KeyType string `json:"key_type"`
	TunType string `json:"tunnel_type"`
	Name    string `json:"name,omitempty"`
}

type warpAccountData struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4 string `json:"v4"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

func createWarpAccount(ctx context.Context) (warpAccountData, error) {
	wgKey, err := randomBytes(32)
	if err != nil {
		return warpAccountData{}, fmt.Errorf("этап 1/4, создание ключа устройства WARP: %w", err)
	}
	serial, err := randomBytes(8)
	if err != nil {
		return warpAccountData{}, fmt.Errorf("этап 1/4, создание идентификатора устройства WARP: %w", err)
	}
	registration := warpRegistrationRequest{
		Key:     base64.StdEncoding.EncodeToString(wgKey),
		TOS:     time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		Model:   "Android",
		Serial:  hex.EncodeToString(serial),
		KeyType: "curve25519",
		TunType: "wireguard",
		Locale:  "ru_RU",
	}
	var registered warpAccountData
	if err := warpAPIRequest(ctx, http.MethodPost, warpAPIBaseURL+"/reg", "", registration, &registered); err != nil {
		return warpAccountData{}, fmt.Errorf("этап 1/4, создание устройства WARP: %w", err)
	}
	if registered.ID == "" || registered.Token == "" {
		return warpAccountData{}, errors.New("этап 1/4, создание устройства WARP: Cloudflare не вернул ID или токен")
	}
	logMasque("этап 1/4 завершён: устройство WARP создано в Cloudflare; этап 2/4 — включаем для него MASQUE")
	return registered, nil
}

func enrollWarpMasque(ctx context.Context, deviceName string) (*warpMasqueConfig, error) {
	registered, err := createWarpAccount(ctx)
	if err != nil {
		return nil, err
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("этап 2/4, создание ключа MASQUE: %w", err)
	}
	privateDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("этап 2/4, кодирование приватного ключа MASQUE: %w", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("этап 2/4, кодирование публичного ключа MASQUE: %w", err)
	}
	enrollment := warpEnrollRequest{
		Key: base64.StdEncoding.EncodeToString(publicDER), KeyType: "secp256r1", TunType: "masque", Name: deviceName,
	}
	var enrolled warpAccountData
	if err := warpAPIRequest(ctx, http.MethodPatch, warpAPIBaseURL+"/reg/"+registered.ID, registered.Token, enrollment, &enrolled); err != nil {
		return nil, fmt.Errorf("этап 2/4, включение MASQUE для устройства WARP: %w", err)
	}
	if len(enrolled.Config.Peers) == 0 {
		return nil, errors.New("этап 2/4, включение MASQUE: Cloudflare не вернул адрес MASQUE")
	}
	logMasque("этап 2/4 завершён: Cloudflare принял ключ MASQUE; этап 3/4 — проверяем адреса и ключ сервера")
	return buildEnrolledWarpConfig(registered, enrolled, privateDER)
}

func buildEnrolledWarpConfig(registered, enrolled warpAccountData, privateDER []byte) (*warpMasqueConfig, error) {
	endpoint, err := endpointHost(enrolled.Config.Peers[0].Endpoint.V4)
	if err != nil {
		return nil, fmt.Errorf("этап 3/4, проверка адреса MASQUE: %w", err)
	}
	cfg := &warpMasqueConfig{
		Version:        warpConfigVersion,
		PrivateKey:     base64.StdEncoding.EncodeToString(privateDER),
		EndpointV4:     endpoint,
		EndpointH2V4:   warpDefaultH2Endpoint,
		EndpointPubKey: enrolled.Config.Peers[0].PublicKey,
		DeviceID:       enrolled.ID,
		AccessToken:    registered.Token,
		IPv4:           enrolled.Config.Interface.Addresses.V4,
		IPv6:           enrolled.Config.Interface.Addresses.V6,
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("этап 3/4, проверка ответа Cloudflare: неполная конфигурация WARP: %w", err)
	}
	logMasque("этап 3/4 завершён: конфигурация MASQUE корректна")
	return cfg, nil
}
