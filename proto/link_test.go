package proto

import (
	"strings"
	"testing"
)

func TestLinkFormatParseRoundTripIPv4AndDomain(t *testing.T) {
	obfs, err := GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	_, srvPub, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cliPriv, _, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}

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
				MTU:              1400,
				Name:             "Сервер-ЕС",
			},
			wantDNS: "77.88.8.8",
			wantMTU: 1400,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link, err := FormatLink(tc.profile)
			if err != nil {
				t.Fatalf("FormatLink: %v", err)
			}
			if !strings.HasPrefix(link, "cake://") {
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
		})
	}
}

func TestParseLinkRejectsInvalidAndLegacySchemes(t *testing.T) {
	obfs, _ := GenerateObfsKey()
	_, srvPub, _ := GenerateX25519KeyPair()
	cliPriv, _, _ := GenerateX25519KeyPair()
	valid, err := FormatLink(ClientProfile{
		Host: "vpn.example.com", Port: 56000, ObfsKey: obfs,
		ServerPublicKey: srvPub, ClientPrivateKey: cliPriv, Address: "10.66.66.2/32",
	})
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.Replace(valid, "cake://", "wdtt://", 1)
	if _, err := ParseLink(legacy); err == nil {
		t.Fatal("legacy wdtt:// link must be rejected")
	}
	if _, err := ParseLink("https://example.com"); err == nil {
		t.Fatal("https link must be rejected")
	}
}
