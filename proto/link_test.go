package proto

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func randomBase64Key(t *testing.T) string {
	t.Helper()
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf[:])
}

func TestLinkFormatParseRoundTripIPv4AndDomain(t *testing.T) {
	obfs, err := GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	srvPub := randomBase64Key(t)
	cliPriv := randomBase64Key(t)

	for _, tc := range []struct {
		name    string
		profile ClientProfile
		wantDNS string
		wantMTU int
	}{
		{
			name: "ipv4 defaults",
			profile: ClientProfile{
				Host:             "203.0.113.10",
				Port:             56000,
				ObfsKey:          obfs,
				ServerPublicKey:  srvPub,
				ClientPrivateKey: cliPriv,
				Address:          "10.66.66.2",
				Name:             "My Phone #1",
			},
			wantDNS: DefaultDNS,
			wantMTU: DefaultMTU,
		},
		{
			name: "domain custom",
			profile: ClientProfile{
				Host:             "vpn.example.com",
				Port:             443,
				ObfsKey:          obfs,
				ServerPublicKey:  srvPub,
				ClientPrivateKey: cliPriv,
				Address:          "10.66.66.7/32",
				DNS:              "77.88.8.8",
				MTU:              1360,
				Name:             "Сервер-ЕС",
			},
			wantDNS: "77.88.8.8",
			wantMTU: 1360,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link, err := FormatLink(tc.profile)
			if err != nil {
				t.Fatalf("FormatLink: %v", err)
			}
			if !strings.HasPrefix(link, "wdtt://") {
				t.Fatalf("unexpected scheme in %q", link)
			}
			got, err := ParseLink(link)
			if err != nil {
				t.Fatalf("ParseLink(%q): %v", link, err)
			}
			if got.Host != tc.profile.Host || got.Port != tc.profile.Port {
				t.Fatalf("endpoint = %s:%d, want %s:%d", got.Host, got.Port, tc.profile.Host, tc.profile.Port)
			}
			if got.ObfsKey != obfs || got.ServerPublicKey != srvPub || got.ClientPrivateKey != cliPriv {
				t.Fatalf("keys mismatch after round-trip: %+v", got)
			}
			if got.DNS != tc.wantDNS || got.MTU != tc.wantMTU {
				t.Fatalf("dns/mtu = %s/%d, want %s/%d", got.DNS, got.MTU, tc.wantDNS, tc.wantMTU)
			}
			if got.Name != tc.profile.Name {
				t.Fatalf("name = %q, want %q", got.Name, tc.profile.Name)
			}
			if !strings.HasSuffix(got.Address, "/32") {
				t.Fatalf("address = %q, want /32 suffix", got.Address)
			}
		})
	}
}

func TestParseLinkRejectsInvalidInputs(t *testing.T) {
	obfs, _ := GenerateObfsKey()
	srvPub := randomBase64Key(t)
	cliPriv := randomBase64Key(t)
	base := ClientProfile{
		Host:             "vpn.example.com",
		Port:             56000,
		ObfsKey:          obfs,
		ServerPublicKey:  srvPub,
		ClientPrivateKey: cliPriv,
		Address:          "10.66.66.2/32",
	}

	if _, err := ParseLink("vless://abc@example.com:443"); err == nil {
		t.Fatal("accepted non-wdtt scheme")
	}

	badAddr := base
	badAddr.Address = "10.66.66.0/24"
	if _, err := badAddr.Normalized(); err == nil {
		t.Fatal("accepted non-/32 CIDR")
	}

	badMTU := base
	badMTU.MTU = 1200
	if _, err := badMTU.Normalized(); err == nil {
		t.Fatal("accepted too-small MTU")
	}

	badPort := base
	badPort.Port = 70000
	if _, err := badPort.Normalized(); err == nil {
		t.Fatal("accepted out-of-range port")
	}

	badKey := base
	badKey.ServerPublicKey = "not-a-key"
	if _, err := badKey.Normalized(); err == nil {
		t.Fatal("accepted invalid server key")
	}
}

func TestBuildWireGuardConfig(t *testing.T) {
	obfs, _ := GenerateObfsKey()
	srvPub := randomBase64Key(t)
	cliPriv := randomBase64Key(t)
	conf := BuildWireGuardConfig(ClientProfile{
		Host:             "vpn.example.com",
		Port:             56000,
		ObfsKey:          obfs,
		ServerPublicKey:  srvPub,
		ClientPrivateKey: cliPriv,
		Address:          "10.66.66.2/32",
		DNS:              "9.9.9.9",
		MTU:              1380,
	}, "19000")

	for _, want := range []string{
		"PrivateKey = " + cliPriv,
		"Address = 10.66.66.2/32",
		"DNS = 9.9.9.9",
		"MTU = 1380",
		"PublicKey = " + srvPub,
		"Endpoint = 127.0.0.1:19000",
		"AllowedIPs = 0.0.0.0/0",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("config missing %q:\n%s", want, conf)
		}
	}
}
