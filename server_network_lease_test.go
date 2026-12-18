package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// This fixture models kernel side effects and keeps every mutation in memory.
// No test command can reach the host's firewall, interfaces or sysctls.
type networkLeaseFixture struct {
	t                *testing.T
	system           serverNetwork
	config           string
	values           map[string]string
	rules            map[string][][]string
	interfacePresent bool
	alias            string
	failWrite        string
}

func newNetworkLeaseFixture(t *testing.T) *networkLeaseFixture {
	f := &networkLeaseFixture{t: t, config: t.TempDir(), interfacePresent: true, values: map[string]string{}, rules: map[string][][]string{}}
	if err := os.Chmod(f.config, 0700); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv4/conf/all/forwarding", "/proc/sys/net/ipv4/conf/default/forwarding", "/proc/sys/net/ipv4/conf/eth0/forwarding"} {
		f.values[key] = "0"
	}
	f.values["/proc/sys/net/ipv4/conf/all/accept_redirects"] = "1"
	f.rules["filter/INPUT"] = [][]string{{"-s", "192.0.2.50/32", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"}, {"-j", "DROP"}}
	f.system = serverNetwork{
		run: f.run, exists: func(name string) bool { return name == "iptables" },
		interfaces: func() ([]serverNetworkInterface, error) {
			a := []serverNetworkInterface{{name: "eth0", index: 1, up: true, hasIPv4: true}}
			if f.interfacePresent {
				a = append(a, serverNetworkInterface{name: "cake0", index: 2, up: true, hasIPv4: true})
			}
			return a, nil
		},
		readFile: func(path string) ([]byte, error) {
			if path == "/sys/class/net/cake0/ifalias" {
				return []byte(f.alias), nil
			}
			v, ok := f.values[path]
			if !ok {
				return nil, os.ErrNotExist
			}
			return []byte(v + "\n"), nil
		},
		writeFile: func(path string, value []byte, mode os.FileMode) error {
			if f.failWrite == path {
				return errors.New("injected write failure")
			}
			v := strings.TrimSpace(string(value))
			f.values[path] = v
			if path == "/proc/sys/net/ipv4/ip_forward" {
				for k := range f.values {
					if strings.HasSuffix(k, "/forwarding") {
						f.values[k] = v
					}
				}
				if v == "1" {
					f.values["/proc/sys/net/ipv4/conf/all/accept_redirects"] = "0"
				} else {
					f.values["/proc/sys/net/ipv4/conf/all/accept_redirects"] = "1"
				}
			}
			return nil
		},
	}
	return f
}

func (f *networkLeaseFixture) run(input, name string, args ...string) (string, error) {
	if input != "" {
		f.t.Fatalf("unexpected batch %s %v", name, args)
	}
	if name == "ip" {
		switch strings.Join(args, " ") {
		case "-4 route show default", "-4 route show table all":
			return "default via 192.0.2.1 dev eth0", nil
		case "link del dev cake0":
			f.interfacePresent = false
			return "", nil
		case "-j link show dev cake0":
			data, err := json.Marshal([]map[string]any{{"ifindex": 2, "ifalias": f.alias}})
			return string(data), err
		}
		if len(args) == 7 && strings.Join(args[:6], " ") == "link set dev cake0 alias" {
			f.alias = args[6]
			return "", nil
		}
		if len(args) == 6 && strings.Join(args[:5], " ") == "link set dev cake0 alias" {
			f.alias = args[5]
			return "", nil
		}
	}
	if name == "iptables" {
		table := "filter"
		a := append([]string(nil), args...)
		if len(a) >= 2 && a[0] == "-w" {
			a = a[2:]
		}
		if len(a) >= 2 && a[0] == "-t" {
			table = a[1]
			a = a[2:]
		}
		if len(a) >= 1 && a[0] == "-S" {
			var out []string
			for _, chain := range []string{"INPUT", "OUTPUT", "FORWARD", "POSTROUTING"} {
				if len(a) > 1 && a[1] != chain {
					continue
				}
				for _, r := range f.rules[table+"/"+chain] {
					out = append(out, "-A "+chain+" "+strings.Join(r, " "))
				}
			}
			return strings.Join(out, "\n"), nil
		}
		if len(a) > 2 && (a[0] == "-I" || a[0] == "-D") {
			key := table + "/" + a[1]
			r := a[2:]
			if a[0] == "-I" && r[0] == "1" {
				r = r[1:]
			}
			if a[0] == "-I" {
				f.rules[key] = append([][]string{append([]string(nil), r...)}, f.rules[key]...)
				return "", nil
			}
			for i, item := range f.rules[key] {
				if reflect.DeepEqual(item, r) {
					f.rules[key] = append(f.rules[key][:i], f.rules[key][i+1:]...)
					return "", nil
				}
			}
			return "", errors.New("rule not found")
		}
	}
	f.t.Fatalf("unexpected network command %s %v", name, args)
	return "", nil
}

func (f *networkLeaseFixture) start() *serverNetworkLease {
	f.t.Helper()
	old := serverNetworkInputPorts
	serverNetworkInputPorts = [2]int{56000, 56001}
	defer func() { serverNetworkInputPorts = old }()
	if err := f.system.checkpointNetwork(f.config, "eth0", "iptables"); err != nil {
		f.t.Fatal(err)
	}
	if err := f.system.enableForwarding(); err != nil {
		f.t.Fatal(err)
	}
	if err := f.system.setupIPTables("eth0", "cake0"); err != nil {
		f.t.Fatal(err)
	}
	if err := f.system.setupServerInput("iptables", [2]int{56000, 56001}); err != nil {
		f.t.Fatal(err)
	}
	s, err := readServerNetworkLease(f.config)
	if err != nil {
		f.t.Fatal(err)
	}
	s.Process = "999999999:1:00000000-0000-0000-0000-000000000000"
	return s
}

func TestNetworkLeaseRollbackPreservesSshAndRestoresOnlyOwnedChanges(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	before := append([][]string(nil), f.rules["filter/INPUT"]...)
	s := f.start()
	if len(f.rules["filter/INPUT"]) != 4 {
		t.Fatal("UDP permits not added")
	}
	if err := f.system.cleanupNetworkLease(f.config, s, false); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, f.rules["filter/INPUT"]) || len(f.rules["nat/POSTROUTING"]) != 0 || len(f.rules["filter/FORWARD"]) != 0 {
		t.Fatal("foreign rules changed or owned rules left behind", f.rules)
	}
	if f.interfacePresent || f.values["/proc/sys/net/ipv4/ip_forward"] != "0" {
		t.Fatal("initial network not restored")
	}
	if _, err := os.Stat(networkLeasePath(f.config)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("completed journal still active")
	}
}

func TestNetworkLeasePreservesPreexistingForwardingAndRules(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	f.values["/proc/sys/net/ipv4/ip_forward"] = "1"
	f.rules["nat/POSTROUTING"] = [][]string{networkRules("eth0", [2]int{})[0]}
	s := f.start()
	if !s.Existing[0] {
		t.Fatal("existing rule was not recorded")
	}
	if err := f.system.cleanupNetworkLease(f.config, s, false); err != nil {
		t.Fatal(err)
	}
	if f.values["/proc/sys/net/ipv4/ip_forward"] != "1" || len(f.rules["nat/POSTROUTING"]) != 1 {
		t.Fatal("preexisting network was removed")
	}
}

func TestNetworkLeaseRestoresDistinctPerInterfaceForwarding(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	f.values["/proc/sys/net/ipv4/conf/eth0/forwarding"] = "1"
	f.values["/proc/sys/net/ipv4/conf/default/forwarding"] = "1"
	s := f.start()
	if err := f.system.cleanupNetworkLease(f.config, s, false); err != nil {
		t.Fatal(err)
	}
	if f.values["/proc/sys/net/ipv4/ip_forward"] != "0" || f.values["/proc/sys/net/ipv4/conf/eth0/forwarding"] != "1" || f.values["/proc/sys/net/ipv4/conf/default/forwarding"] != "1" {
		t.Fatal("individual forwarding lost", f.values)
	}
}

func TestNetworkLeaseUnavailableMSSDoesNotBlockVPNOrRecovery(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	run := f.system.run
	f.system.run = func(input, name string, args ...string) (string, error) {
		if name == "iptables" && strings.Contains(strings.Join(args, " "), "-t mangle") {
			return "", errors.New("mangle unavailable")
		}
		return run(input, name, args...)
	}
	s := f.start()
	if !s.SkipMSS {
		t.Fatal("optional MSS not disabled")
	}
	if err := f.system.cleanupNetworkLease(f.config, s, false); err != nil {
		t.Fatal(err)
	}
	if f.interfacePresent || f.values["/proc/sys/net/ipv4/ip_forward"] != "0" {
		t.Fatal("optional MSS blocked recovery")
	}
}

func TestNetworkLeaseKeepsForwardingWhenAnotherManagerChangesNetwork(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	s := f.start()
	foreign := []string{"-p", "udp", "--dport", "5353", "-j", "ACCEPT"}
	f.rules["filter/INPUT"] = append(f.rules["filter/INPUT"], foreign)
	if err := f.system.cleanupNetworkLease(f.config, s, false); err != nil {
		t.Fatal(err)
	}
	if f.values["/proc/sys/net/ipv4/ip_forward"] != "1" || !reflect.DeepEqual(f.rules["filter/INPUT"][2], foreign) {
		t.Fatal("foreign change not preserved")
	}
}

func TestNetworkLeaseDoesNotDeleteReplacementInterfaceAndCanResume(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	s := f.start()
	alias := f.alias
	f.alias = "foreign VPN"
	if err := f.system.cleanupNetworkLease(f.config, s, false); err == nil {
		t.Fatal("foreign interface accepted")
	}
	if !f.interfacePresent {
		t.Fatal("foreign interface deleted")
	}
	if _, err := os.Stat(networkLeasePath(f.config)); err != nil {
		t.Fatal("recovery journal lost")
	}
	f.alias = alias
	if err := f.system.cleanupNetworkLease(f.config, s, false); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkLeaseForwardingRestoreIsResumable(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	s := f.start()
	f.failWrite = "/proc/sys/net/ipv4/conf/eth0/forwarding"
	if err := f.system.cleanupNetworkLease(f.config, s, false); err == nil {
		t.Fatal("failure hidden")
	}
	s, err := readServerNetworkLease(f.config)
	if err != nil || !s.Restoring {
		t.Fatal("restore phase lost", err)
	}
	s.Process = "999999999:1:00000000-0000-0000-0000-000000000000"
	f.failWrite = ""
	if err := f.system.cleanupNetworkLease(f.config, s, false); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkLeaseRefusesActiveOwnerAndUnsafeJournal(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	s := f.start()
	s.Process = serverProcessIdentity(os.Getpid())
	if err := f.system.cleanupNetworkLease(f.config, s, false); err == nil {
		t.Fatal("active daemon cleanup allowed")
	}
	path := networkLeasePath(f.config)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readServerNetworkLease(f.config); err == nil {
		t.Fatal("public journal accepted")
	}
	os.Remove(path)
	target := filepath.Join(f.config, "other")
	os.WriteFile(target, data, 0600)
	os.Symlink(target, path)
	if _, err := readServerNetworkLease(f.config); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestNetworkLeaseCheckpointPrecedesFirewallMutation(t *testing.T) {
	f := newNetworkLeaseFixture(t)
	if err := f.system.checkpointNetwork(f.config, "eth0", "iptables"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(networkLeasePath(f.config))
	if err != nil {
		t.Fatal(err)
	}
	var s serverNetworkLease
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if s.Alias != f.alias || s.Interface != 2 || f.values["/proc/sys/net/ipv4/ip_forward"] != "0" || len(f.rules["filter/INPUT"]) != 2 {
		t.Fatal("network changed before checkpoint")
	}
}
