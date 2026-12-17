package main

import (
	"errors"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestServerDefaultInterface(t *testing.T) {
	eth := serverNetworkInterface{name: "eth0", up: true, hasIPv4: true}
	for _, test := range []struct {
		name, routes, want string
		interfaces         []serverNetworkInterface
		commandError       bool
	}{
		{"via gateway", "default via 192.0.2.1 dev eth0 proto static", "eth0", []serverNetworkInterface{eth}, false},
		{"direct", "default dev eth0 scope link", "eth0", []serverNetworkInterface{eth}, false},
		{"minimal direct", "default dev eth0", "eth0", []serverNetworkInterface{eth}, false},
		{"LXC without route", "", "eth0", []serverNetworkInterface{{name: "lo", up: true, loopback: true}, eth, {name: "wdtt0", up: true, hasIPv4: true}}, false},
		{"actual name containing at", "default dev wan@home", "wan@home", []serverNetworkInterface{{name: "wan@home", up: true, hasIPv4: true}}, false},
		{"tunnel default", "default dev wg-exit scope link", "wg-exit", []serverNetworkInterface{{name: "wg-exit", up: true, hasIPv4: true}, eth}, false},
		{"missing route device", "default dev absent", "", []serverNetworkInterface{eth}, false},
		{"not ready", "", "", []serverNetworkInterface{{name: "eth0"}}, false},
		{"ambiguous fallback", "", "", []serverNetworkInterface{eth, {name: "eth1", up: true, hasIPv4: true}}, false},
		{"blocked route", "blackhole default", "", []serverNetworkInterface{eth}, false},
		{"own interface", "default dev wdtt0", "", []serverNetworkInterface{{name: "wdtt0", up: true, hasIPv4: true}}, false},
		{"command failure", "RTNETLINK answers: Network is unreachable", "", []serverNetworkInterface{eth}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			system := serverNetwork{
				run: func(input, name string, args ...string) (string, error) {
					if input != "" || name != "ip" || !reflect.DeepEqual(args, []string{"-4", "route", "show", "default"}) {
						t.Fatalf("unexpected command %s %v", name, args)
					}
					if test.commandError {
						return test.routes, errors.New("injected route error")
					}
					return test.routes, nil
				},
				interfaces: func() ([]serverNetworkInterface, error) { return test.interfaces, nil },
			}
			got, err := system.defaultInterface()
			if got != test.want || (err == nil) != (test.want != "") {
				t.Fatalf("got %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestServerNetworkCommandDoesNotParseDiagnostics(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	output, err := serverNetworkCommand("", "sh", "-c", "printf eth0; printf diagnostic >&2")
	if err != nil || output != "eth0" {
		t.Fatalf("stderr became stdout: %q %v", output, err)
	}
	output, err = serverNetworkCommand("", "sh", "-c", "printf eth0; printf denied >&2; exit 1")
	if err == nil || output != "" || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("failed command accepted: %q %v", output, err)
	}
}

func TestServerForwardingRequiresConfirmedValueAndAllowsReadOnlyEnabledSysctl(t *testing.T) {
	for _, test := range []struct {
		name, initial, after  string
		writeError, readError bool
		wantError             bool
		wantWrites            int
	}{
		{"already enabled read only", "1\n", "", true, false, false, 0},
		{"enable", "0\n", "1\n", false, false, false, 1},
		{"denied", "0\n", "", true, false, true, 1},
		{"not applied", "0\n", "0\n", false, false, true, 1},
		{"cannot inspect", "", "", false, true, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			writes := 0
			value := test.initial
			system := serverNetwork{
				readFile: func(path string) ([]byte, error) {
					if path != "/proc/sys/net/ipv4/ip_forward" {
						t.Fatal(path)
					}
					if test.readError {
						return nil, errors.New("denied")
					}
					return []byte(value), nil
				},
				writeFile: func(path string, data []byte, mode os.FileMode) error {
					writes++
					if test.writeError {
						return errors.New("read only")
					}
					value = test.after
					return nil
				},
			}
			if err := system.enableForwarding(); (err != nil) != test.wantError || writes != test.wantWrites {
				t.Fatalf("err=%v writes=%d", err, writes)
			}
		})
	}
}

func TestServerFirewallOwnershipIsExact(t *testing.T) {
	owned := "-A POSTROUTING -s 10.66.66.0/24 -o eth0@if12 -m comment --comment \"WDTT_MANAGED\" -j MASQUERADE"
	for _, test := range []struct {
		line  string
		owned bool
	}{
		{owned, true},
		{strings.Replace(owned, "WDTT_MANAGED", "FOREIGN", 1), false},
		{strings.Replace(owned, "10.66.66.0/24", "10.66.67.0/24", 1), false},
		{strings.Replace(owned, " -j", " -p tcp -j", 1), false},
		{strings.Replace(owned, "MASQUERADE", "ACCEPT", 1), false},
		{strings.Replace(owned, " -o", " ! -o", 1), false},
	} {
		_, got := iptablesChainState(test.line, "POSTROUTING", "wdtt0")
		if (len(got) == 1) != test.owned {
			t.Fatal(test.line)
		}
	}
	if managedNFTExpression([]map[string]any{nftSourceMatch(), nftInterfaceMatch("oifname", "eth0@if12"), {"masquerade": nil}}, "postrouting", "wdtt0") != true {
		t.Fatal("legacy native NFT rule not recognized")
	}
	if managedNFTExpression([]map[string]any{nftSourceMatch(), nftInterfaceMatch("oifname", "eth0"), {"counter": nil}, {"masquerade": nil}}, "postrouting", "wdtt0") {
		t.Fatal("extended foreign rule adopted")
	}
}

func TestServerNFTRejectsUnreadableStateAndFailedWrites(t *testing.T) {
	for _, output := range []string{"permission denied", `{}`, `{"nftables":null}`} {
		system := serverNetwork{run: func(string, string, ...string) (string, error) { return output, nil }}
		if err := system.setupNFT("eth0", "wdtt0"); err == nil {
			t.Fatal("invalid nft state accepted", output)
		}
	}
	mutated := false
	system := serverNetwork{run: func(input, name string, args ...string) (string, error) {
		if input != "" {
			mutated = true
			return "", errors.New("injected batch failure")
		}
		return `{"nftables":[]}`, nil
	}}
	if err := system.setupNFT("eth0", "wdtt0"); err == nil || !mutated {
		t.Fatal("NFT failure was reported as success", err)
	}
	system.run = func(input, name string, args ...string) (string, error) { return `{"nftables":[]}`, nil }
	if err := system.setupNFT("eth0", "wdtt0"); err == nil {
		t.Fatal("NFT success without installed rules was accepted")
	}
}

// This helper can only modify an explicitly different network namespace. The
// parent test and ordinary `go test` process never configure host networking.
