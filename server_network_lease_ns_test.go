package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestNetworkLeaseNamespace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux network namespace")
	}
	if os.Getenv("Cake_LEASE_NAMESPACE_CHILD") != "1" {
		for _, tool := range []string{"unshare", "ip", "iptables", "nft"} {
			if !commandExists(tool) {
				t.Skip("isolated test requires " + tool)
			}
		}
		if out, err := exec.Command("unshare", "--user", "--map-root-user", "--net", "true").CombinedOutput(); err != nil {
			t.Skipf("isolated namespaces unavailable: %s", out)
		}
		original, err := os.Open("/proc/self/ns/net")
		if err != nil {
			t.Fatal(err)
		}
		defer original.Close()
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", binary, "-test.run=^TestNetworkLeaseNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "Cake_LEASE_NAMESPACE_CHILD=1")
		cmd.ExtraFiles = []*os.File{original}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated lease acceptance: %v\n%s", err, out)
		} else {
			t.Log(string(out))
		}
		return
	}
	requireNATTestNamespace(t) // Refuse all firewall mutations in the caller's namespace.
	t.Setenv("XTABLES_LOCKFILE", filepath.Join(t.TempDir(), "xtables.lock"))
	natTestCommand(t, "ip", "link", "set", "lo", "up")
	natTestCommand(t, "ip", "link", "add", "eth0", "type", "dummy")
	natTestCommand(t, "ip", "link", "set", "eth0", "up")
	natTestCommand(t, "ip", "addr", "add", "192.0.2.2/24", "dev", "eth0")
	natTestCommand(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	for _, scenario := range []string{"iptables", "nft", "nft-with-foreign-set"} {
		t.Run(scenario, func(t *testing.T) {
			backend := scenario
			if scenario == "nft-with-foreign-set" {
				backend = "nft"
			}
			natTestCommand(t, "nft", "flush", "ruleset") // Only this verified disposable network namespace.
			natTestCommand(t, "ip", "link", "add", "cake0", "type", "dummy")
			natTestCommand(t, "ip", "link", "set", "cake0", "up")
			natTestCommand(t, "ip", "addr", "add", "10.66.66.1/24", "dev", "cake0")
			system := localServerNetwork()
			system.exists = func(name string) bool {
				if backend == "nft" {
					return name == "nft"
				}
				return commandExists(name)
			}
			if err := system.writeFile("/proc/sys/net/ipv4/ip_forward", []byte("0\n"), 0644); err != nil {
				t.Fatal(err)
			}
			var before string
			if backend == "iptables" {
				natTestCommand(t, "iptables", "-A", "INPUT", "-s", "192.0.2.50", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
				natTestCommand(t, "iptables", "-A", "INPUT", "-j", "DROP")
				before = natTestCommand(t, "iptables", "-S", "INPUT")
			} else {
				natTestCommand(t, "nft", "add", "table", "inet", "foreign")
				natTestCommand(t, "nft", "add", "chain", "inet", "foreign", "input", "{ type filter hook input priority 10; policy drop; }")
				natTestCommand(t, "nft", "add", "rule", "inet", "foreign", "input", "ip", "saddr", "192.0.2.50", "tcp", "dport", "22", "accept")
				before = natTestCommand(t, "nft", "-j", "list", "table", "inet", "foreign")
			}
			config := t.TempDir()
			os.Chmod(config, 0700)
			old := serverNetworkInputPorts
			serverNetworkInputPorts = [2]int{56000, 56001}
			defer func() { serverNetworkInputPorts = old }()
			if err := system.checkpointNetwork(config, "eth0", backend); err != nil {
				t.Fatal(err)
			}
			if _, err := system.setup("cake0"); err != nil {
				t.Fatal(err)
			}
			if err := system.setupServerInput(backend, serverNetworkInputPorts); err != nil {
				t.Fatal(err)
			}
			if err := system.setupServerMSS(backend); err != nil {
				t.Fatal(err)
			}
			state, err := readServerNetworkLease(config)
			if err != nil {
				t.Fatal(err)
			}
			if backend == "nft" {
				objects, err := system.nftState()
				if err != nil {
					t.Fatal(err)
				}
				for i, expr := range networkNFTExpressions("eth0", state.InputPorts) {
					if expr == nil {
						continue
					}
					found := false
					family, chain := networkNFTLocation(i)
					for _, o := range objects {
						if r := o.Rule; r != nil && r.Family == family && r.Table == "cake" && r.Chain == chain && sameNetworkExpression(r.Expr, expr) {
							found = true
						}
					}
					if !found {
						t.Fatalf("actual nft expression %d did not match recovery plan: %v", i, objects)
					}
				}
			}
			if scenario == "nft-with-foreign-set" {
				natTestCommand(t, "nft", "add", "set", "inet", "cake", "operator", "{ type ipv4_addr; }")
				natTestCommand(t, "nft", "add", "element", "inet", "cake", "operator", "{ 192.0.2.50 }")
			}
			if err := system.cleanupNetworkLease(config, state, true); err != nil {
				t.Fatal(err)
			}
			var after string
			if backend == "iptables" {
				after = natTestCommand(t, "iptables", "-S", "INPUT")
			} else {
				after = natTestCommand(t, "nft", "-j", "list", "table", "inet", "foreign")
			}
			if before != after {
				t.Fatal("foreign SSH policy changed", before, after)
			}
			expectedForward := "0"
			if scenario == "nft-with-foreign-set" {
				expectedForward = "1"
				set := natTestCommand(t, "nft", "list", "set", "inet", "cake", "operator")
				if !strings.Contains(set, "192.0.2.50") {
					t.Fatal("foreign set lost", set)
				}
			}
			if v, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(v)) != expectedForward {
				t.Fatal("incorrect forwarding recovery", string(v), expectedForward)
			}
		})
	}
}

func TestNetworkLeaseInstallsAndCleansUpMSSWithoutManageInput(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	old := serverNetworkInputPorts
	serverNetworkInputPorts = [2]int{}
	defer func() { serverNetworkInputPorts = old }()

	beforeInput := append([][]string(nil), f.rules["filter/INPUT"]...)
	if err := f.system.checkpointNetwork(f.config, "eth0", "iptables"); err != nil {
		t.Fatal(err)
	}
	if err := f.system.setupIPTables("eth0", "cake0"); err != nil {
		t.Fatal(err)
	}
	if err := f.system.setupServerMSS("iptables"); err != nil {
		t.Fatal(err)
	}
	if len(f.rules["mangle/FORWARD"]) != 2 {
		t.Fatalf("mangle/FORWARD rules = %d, want 2", len(f.rules["mangle/FORWARD"]))
	}
	if !reflect.DeepEqual(beforeInput, f.rules["filter/INPUT"]) {
		t.Fatal("filter/INPUT changed when manage_input is disabled")
	}

	state, err := readServerNetworkLease(f.config)
	if err != nil {
		t.Fatal(err)
	}
	state.Process = "999999999:1:00000000-0000-0000-0000-000000000000"
	if err := f.system.cleanupNetworkLease(f.config, state, false); err != nil {
		t.Fatal(err)
	}
	if len(f.rules["mangle/FORWARD"]) != 0 {
		t.Fatalf("mangle/FORWARD rules remained after cleanup: %v", f.rules["mangle/FORWARD"])
	}
}
