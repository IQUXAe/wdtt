package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"wdtt.local/proto"
)

func TestGenerateAndDeriveWireGuardKeyPair(t *testing.T) {
	priv, pub, err := generateKeyPair()
	if err != nil {
		t.Fatalf("generateKeyPair: %v", err)
	}
	derived, err := publicKeyFromPrivate(priv)
	if err != nil {
		t.Fatalf("publicKeyFromPrivate: %v", err)
	}
	if derived != pub {
		t.Fatalf("derived pub = %q, want %q", derived, pub)
	}
	hexKey, err := proto.WGKeyToHex(pub)
	if err != nil || len(hexKey) != 64 {
		t.Fatalf("WGKeyToHex failed: len=%d err=%v", len(hexKey), err)
	}
}

func TestServerConfigCLIRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	var out bytes.Buffer
	err := runServerSubcommand("init", []string{
		"-config", cfgPath,
		"-host", "vpn.example.com",
		"-peer", "phone",
		"-dns", "77.88.8.8",
		"-mtu", "1360",
	}, &out)
	if err != nil {
		t.Fatalf("init: %v", err)
	}

	var initLink string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "wdtt://") {
			initLink = line
			break
		}
	}
	if initLink == "" {
		t.Fatalf("init did not print wdtt:// link:\n%s", out.String())
	}
	parsedInit, err := proto.ParseLink(initLink)
	if err != nil {
		t.Fatalf("ParseLink(init): %v", err)
	}
	if parsedInit.Host != "vpn.example.com" || parsedInit.Address != "10.66.66.2/32" || parsedInit.Name != "phone" {
		t.Fatalf("unexpected init link profile: %+v", parsedInit)
	}

	// Refuse overwrite without -force.
	out.Reset()
	if err := runServerSubcommand("init", []string{"-config", cfgPath}, &out); err == nil {
		t.Fatal("init overwrote existing config without -force")
	}

	// Add second peer and verify sequential IP allocation + link parsing.
	out.Reset()
	if err := runServerSubcommand("add-peer", []string{"-config", cfgPath, "-name", "laptop", "-host", "vpn.example.com"}, &out); err != nil {
		t.Fatalf("add-peer: %v", err)
	}
	var addLink string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "wdtt://") {
			addLink = line
			break
		}
	}
	parsedAdd, err := proto.ParseLink(addLink)
	if err != nil {
		t.Fatalf("ParseLink(add-peer): %v", err)
	}
	if parsedAdd.Address != "10.66.66.3/32" || parsedAdd.Name != "laptop" {
		t.Fatalf("unexpected add-peer link profile: %+v", parsedAdd)
	}

	// List peers.
	out.Reset()
	if err := runServerSubcommand("list-peers", []string{"-config", cfgPath}, &out); err != nil {
		t.Fatalf("list-peers: %v", err)
	}
	if !strings.Contains(out.String(), "phone\t10.66.66.2/32") || !strings.Contains(out.String(), "laptop\t10.66.66.3/32") {
		t.Fatalf("unexpected list-peers output:\n%s", out.String())
	}

	// Duplicate peer name must fail save validation.
	cfg, err := loadServerConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadServerConfig: %v", err)
	}
	cfg.Peers = append(cfg.Peers, cfg.Peers[0])
	if err := validateAndNormalizeServerConfig(cfg); err == nil {
		t.Fatal("accepted duplicate peer name/key/address")
	}

	// Delete first peer.
	out.Reset()
	if err := runServerSubcommand("del-peer", []string{"-config", cfgPath, "-name", "phone"}, &out); err != nil {
		t.Fatalf("del-peer: %v", err)
	}
	cfg, err = loadServerConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadServerConfig after delete: %v", err)
	}
	if len(cfg.Peers) != 1 || cfg.Peers[0].Name != "laptop" {
		t.Fatalf("unexpected remaining peers: %+v", cfg.Peers)
	}
}
