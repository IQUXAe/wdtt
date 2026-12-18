package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"cake-net/proto"
)

func TestServerCLIInitAddListDelPeer(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	var out bytes.Buffer
	if err := runServerSubcommand("init", []string{"-config", cfgPath, "-host", "203.0.113.1", "-peer", "alpha", "-mtu", "1400"}, &out); err != nil {
		t.Fatalf("init: %v", err)
	}
	var initLink string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "cake://") {
			initLink = strings.TrimSpace(line)
		}
	}
	if initLink == "" {
		t.Fatalf("init did not print cake:// link:\n%s", out.String())
	}
	parsed, err := proto.ParseLink(initLink)
	if err != nil {
		t.Fatalf("ParseLink: %v", err)
	}
	if parsed.Address != "10.66.66.2/32" || parsed.MTU != 1400 || parsed.Name != "alpha" {
		t.Fatalf("parsed link = %+v", parsed)
	}

	out.Reset()
	if err := runServerSubcommand("add-peer", []string{"-config", cfgPath, "-name", "beta", "-host", "vpn.example.com", "-dns", "8.8.8.8"}, &out); err != nil {
		t.Fatalf("add-peer: %v", err)
	}
	var betaLink string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "cake://") {
			betaLink = strings.TrimSpace(line)
		}
	}
	parsedBeta, err := proto.ParseLink(betaLink)
	if err != nil {
		t.Fatalf("ParseLink(beta): %v", err)
	}
	if parsedBeta.Address != "10.66.66.3/32" || parsedBeta.DNS != "8.8.8.8" {
		t.Fatalf("parsedBeta = %+v", parsedBeta)
	}

	out.Reset()
	if err := runServerSubcommand("list-peers", []string{"-config", cfgPath}, &out); err != nil {
		t.Fatalf("list-peers: %v", err)
	}
	if !strings.Contains(out.String(), "alpha") || !strings.Contains(out.String(), "beta") {
		t.Fatalf("unexpected list output:\n%s", out.String())
	}
	if err := runServerSubcommand("del-peer", []string{"-config", cfgPath, "-name", "alpha"}, &out); err != nil {
		t.Fatalf("del-peer: %v", err)
	}
}

func TestValidateServerConfigRejectsInvalidMTU(t *testing.T) {
	priv, _, err := proto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	obfs, err := proto.GenerateObfsKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ServerConfig{Listen: "0.0.0.0:56000", MTU: 500, ServerPrivateKey: priv, ObfsKey: obfs}
	if err := validateAndNormalizeServerConfig(cfg); err == nil {
		t.Fatal("expected invalid MTU error")
	}
}
