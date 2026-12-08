package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"wdtt.local/proto"
)

func randomTestWGKey(t *testing.T) string {
	t.Helper()
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf[:])
}

func TestDecodeNativeStartupSecrets(t *testing.T) {
	want := nativeStartupSecrets{
		Link:              "wdtt://key@example.com:56000?pk=a&sk=b&addr=10.66.66.2/32",
		ObfsKey:           "obfs-override",
		ServerPublicKey:   "srv-pub",
		ClientPrivateKey:  "cli-priv",
		ClientAddress:     "10.66.66.2/32",
		DNS:               "77.88.8.8",
		MTU:               1360,
		SocksUsername:     "local-user",
		SocksPassword:     "local-password",
		TeamsStore:        "/local/private/guest.enc",
		TeamsKey:          "fixture-key",
		TeamsRetryPending: true,
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)

	got, err := decodeNativeStartupSecrets(payload)
	if err != nil {
		t.Fatalf("decodeNativeStartupSecrets: %v", err)
	}
	if got != want {
		t.Fatalf("decoded secrets = %#v, want %#v", got, want)
	}
}

func TestDecodeNativeStartupSecretsRejectsInvalidInput(t *testing.T) {
	for _, payload := range []string{"", "%%%", strings.Repeat("A", base64.RawURLEncoding.EncodedLen(32*1024)+1)} {
		if _, err := decodeNativeStartupSecrets(payload); err == nil {
			t.Fatalf("decodeNativeStartupSecrets(%q) succeeded", payload)
		}
	}
}

func TestDecodeNativeStartupSecretsSizeBoundary(t *testing.T) {
	const limit = 32 * 1024
	raw, err := json.Marshal(nativeStartupSecrets{ObfsKey: "boundary"})
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, []byte(strings.Repeat(" ", limit-len(raw)))...)
	got, err := decodeNativeStartupSecrets(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil || got.ObfsKey != "boundary" {
		t.Fatalf("configuration at limit rejected: %v", err)
	}
	raw = append(raw, ' ')
	if _, err := decodeNativeStartupSecrets(base64.RawURLEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("configuration above decoded limit accepted")
	}
}

func TestResolveClientProfileFromLinkAndDynamicOverrides(t *testing.T) {
	obfs, err := proto.GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	srvPub := randomTestWGKey(t)
	cliPriv := randomTestWGKey(t)
	link, err := proto.FormatLink(proto.ClientProfile{
		Host:             "vpn.example.com",
		Port:             56000,
		ObfsKey:          obfs,
		ServerPublicKey:  srvPub,
		ClientPrivateKey: cliPriv,
		Address:          "10.66.66.2/32",
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := resolveClientProfile(
		"", "edge.example.com:443", "", "", "", "", "77.88.8.8", 1360,
		nativeStartupSecrets{Link: link},
	)
	if err != nil {
		t.Fatalf("resolveClientProfile: %v", err)
	}
	if got.Host != "edge.example.com" || got.Port != 443 || got.DNS != "77.88.8.8" || got.MTU != 1360 {
		t.Fatalf("unexpected profile overrides: %+v", got)
	}

	explicit, err := resolveClientProfile(
		"", "198.51.100.2:56000", obfs, srvPub, cliPriv, "10.66.66.5", "", 0,
		nativeStartupSecrets{},
	)
	if err != nil {
		t.Fatalf("resolveClientProfile explicit: %v", err)
	}
	if explicit.Address != "10.66.66.5/32" || explicit.DNS != proto.DefaultDNS || explicit.MTU != proto.DefaultMTU {
		t.Fatalf("unexpected explicit profile: %+v", explicit)
	}
}
