package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func requireNATTestNamespace(t *testing.T) *os.File {
	t.Helper()
	current, err := os.Readlink("/proc/self/ns/net")
	// The parent passes its already-open namespace descriptor. Checking another
	// process through /proc can be denied by ptrace/user-namespace restrictions.
	original, fdErr := os.Readlink("/proc/self/fd/3")
	if err != nil || fdErr != nil || !strings.HasPrefix(original, "net:[") || current == original || os.Geteuid() != 0 {
		t.Fatal("network namespace isolation was not established")
	}
	file := os.NewFile(3, "original-test-network-namespace")
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func natTestCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, output)
	}
	return string(output)
}

func startNATTestProcess(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	reader, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ready := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(reader)
		ready <- scanner.Scan() && scanner.Text() == "READY"
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatalf("fixture did not start: %s", stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fixture startup timed out")
	}
	return cmd.Process.Pid
}

func TestServerNATHTTPPeer(t *testing.T) {
	mode := os.Getenv("CAKE_NAT_HTTP_PEER")
	if mode == "" {
		return
	}
	requireNATTestNamespace(t)
	if mode == "listen" {
		listener, err := net.Listen("tcp", "192.0.2.1:18080")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("READY")
		server := &http.Server{ReadHeaderTimeout: 3 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.RemoteAddr) })}
		_ = server.Serve(listener)
		return
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Get("http://192.0.2.1:18080")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || !strings.HasPrefix(string(body), "192.0.2.2:") {
		t.Fatalf("actual MASQUERADE not proven: %q %v", body, err)
	}
}

func TestServerNATNetworkNamespace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux network namespace acceptance")
	}
	if os.Getenv("CAKE_NAT_NAMESPACE_CHILD") != "1" {
		for _, tool := range []string{"unshare", "ip", "iptables", "iptables-restore", "nft", "nsenter"} {
			if !commandExists(tool) {
				t.Skip("isolated network test requires " + tool)
			}
		}
		if output, err := exec.Command("unshare", "--user", "--map-root-user", "--net", "true").CombinedOutput(); err != nil {
			t.Skipf("unprivileged namespaces unavailable: %v %s", err, output)
		}
		original, err := os.Open("/proc/self/ns/net")
		if err != nil {
			t.Fatal(err)
		}
		defer original.Close()
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", executable, "-test.run=^TestServerNATNetworkNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "CAKE_NAT_NAMESPACE_CHILD=1")
		cmd.ExtraFiles = []*os.File{original}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated acceptance failed: %v\n%s", err, output)
		} else {
			t.Log(string(output))
		}
		return
	}
	originalNamespace := requireNATTestNamespace(t)
	t.Setenv("XTABLES_LOCKFILE", filepath.Join(t.TempDir(), "xtables.lock"))
	wanPID := startNATTestProcess(t, exec.Command("unshare", "--net", "sh", "-c", "echo READY; exec sleep 120"))
	clientPID := startNATTestProcess(t, exec.Command("unshare", "--net", "sh", "-c", "echo READY; exec sleep 120"))
	natTestCommand(t, "ip", "link", "set", "lo", "up")
	for _, pair := range [][3]string{{"eth0", "wan-peer", strconv.Itoa(wanPID)}, {"cake0", "client-peer", strconv.Itoa(clientPID)}} {
		natTestCommand(t, "ip", "link", "add", pair[0], "type", "veth", "peer", "name", pair[1])
		natTestCommand(t, "ip", "link", "set", pair[1], "netns", pair[2])
		natTestCommand(t, "ip", "link", "set", pair[0], "up")
	}
	natTestCommand(t, "ip", "addr", "add", "192.0.2.2/24", "dev", "eth0")
	natTestCommand(t, "ip", "addr", "add", "10.66.66.1/24", "dev", "cake0")
	peerCommand := func(pid int, args ...string) string {
		return natTestCommand(t, "nsenter", append([]string{"-t", strconv.Itoa(pid), "-n", "ip"}, args...)...)
	}
	peerCommand(wanPID, "link", "set", "wan-peer", "up")
	peerCommand(wanPID, "addr", "add", "192.0.2.1/24", "dev", "wan-peer")
	peerCommand(clientPID, "link", "set", "client-peer", "up")
	peerCommand(clientPID, "addr", "add", "10.66.66.2/24", "dev", "client-peer")
	peerCommand(clientPID, "route", "add", "default", "via", "10.66.66.1")
	if link := natTestCommand(t, "ip", "-o", "link", "show", "eth0"); !strings.Contains(link, "eth0@if") {
		t.Fatal("fixture does not reproduce LXC name@peer", link)
	}
	system := localServerNetwork()
	if got, err := system.defaultInterface(); err != nil || got != "eth0" {
		t.Fatalf("LXC without default: %q %v", got, err)
	}
	natTestCommand(t, "ip", "route", "add", "default", "dev", "eth0")
	if got, err := system.defaultInterface(); err != nil || got != "eth0" {
		t.Fatalf("direct default: %q %v", got, err)
	}
	natTestCommand(t, "ip", "route", "replace", "default", "via", "192.0.2.1", "dev", "eth0")
	executable, _ := os.Executable()
	server := exec.Command("nsenter", "-t", strconv.Itoa(wanPID), "-n", executable, "-test.run=^TestServerNATHTTPPeer$")
	server.Env = append(os.Environ(), "CAKE_NAT_HTTP_PEER=listen")
	server.ExtraFiles = []*os.File{originalNamespace}
	startNATTestProcess(t, server)
	proveTraffic := func(t *testing.T) {
		t.Helper()
		cmd := exec.Command("nsenter", "-t", strconv.Itoa(clientPID), "-n", executable, "-test.run=^TestServerNATHTTPPeer$")
		cmd.Env = append(os.Environ(), "CAKE_NAT_HTTP_PEER=connect")
		cmd.ExtraFiles = []*os.File{originalNamespace}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("real client/router/WAN HTTP failed: %v\n%s", err, output)
		}
	}
	t.Run("iptables repairs stale duplicates and shadowed forward", func(t *testing.T) {
		natTestCommand(t, "iptables", "-A", "FORWARD", "-j", "DROP")
		for _, direction := range []string{"-i", "-o"} {
			natTestCommand(t, "iptables", "-A", "FORWARD", direction, "cake0", "-m", "comment", "--comment", serverFirewallComment, "-j", "ACCEPT")
		}
		for _, iface := range []string{"eth0@if12", "eth0", "eth0", "eth0", "eth0", "eth0", "eth0", "eth0"} {
			natTestCommand(t, "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "10.66.66.0/24", "-o", iface, "-m", "comment", "--comment", serverFirewallComment, "-j", "MASQUERADE")
		}
		foreign := "-A POSTROUTING -s 10.66.66.0/24 -o eth0 -m comment --comment FOREIGN_CONTROL -j MASQUERADE"
		natTestCommand(t, "iptables", strings.Fields("-t nat "+foreign)...)
		natTestCommand(t, "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "10.66.67.0/24", "-o", "eth0", "-m", "comment", "--comment", serverFirewallComment, "-j", "MASQUERADE")
		if result, err := system.setup("cake0"); err != nil || !strings.Contains(result, "✅") {
			t.Fatalf("setup: %q %v", result, err)
		}
		before := natTestCommand(t, "iptables", "-t", "nat", "-S", "POSTROUTING")
		if !strings.Contains(before, foreign) || !strings.Contains(before, "10.66.67.0/24") || strings.Contains(before, "@if") {
			t.Fatal("foreign rules lost or stale LXC rule survived", before)
		}
		if _, err := system.setup("cake0"); err != nil {
			t.Fatal(err)
		}
		if after := natTestCommand(t, "iptables", "-t", "nat", "-S", "POSTROUTING"); after != before {
			t.Fatal("repeat changed NAT rules", after)
		}
		proveTraffic(t)
		// A failed atomic restore must not report success or alter old rules.
		natTestCommand(t, "iptables", "-A", "FORWARD", "-i", "cake0", "-m", "comment", "--comment", serverFirewallComment, "-j", "ACCEPT")
		before = natTestCommand(t, "iptables", "-S", "FORWARD")
		failure := system
		failure.run = func(input, name string, args ...string) (string, error) {
			if name == "iptables-restore" {
				return "", errors.New("injected restore failure")
			}
			return system.run(input, name, args...)
		}
		if result, err := failure.setup("cake0"); err == nil || result != "" {
			t.Fatal("failed restore reported success", result, err)
		}
		if after := natTestCommand(t, "iptables", "-S", "FORWARD"); after != before {
			t.Fatal("failed restore changed rules")
		}
		minimal := system
		minimal.exists = func(name string) bool { return name != "iptables-restore" && system.exists(name) }
		if _, err := minimal.setup("cake0"); err != nil {
			t.Fatal("minimal iptables-only repair failed", err)
		}
		proveTraffic(t)
	})
	t.Run("native nft repeats preserve foreign rules and transport traffic", func(t *testing.T) {
		natTestCommand(t, "nft", "flush", "ruleset") // isolated namespace only
		native := system
		native.exists = func(name string) bool { return name == "nft" }
		if result, err := native.setup("cake0"); err != nil || !strings.Contains(result, "nft") {
			t.Fatalf("nft setup: %q %v", result, err)
		}
		for i := 0; i < 7; i++ {
			natTestCommand(t, "nft", "add", "rule", "ip", "cake", "postrouting", "ip", "saddr", "10.66.66.0/24", "oifname", `"eth0@if12"`, "masquerade")
		}
		natTestCommand(t, "nft", "add", "rule", "ip", "cake", "postrouting", "ip", "saddr", "10.66.67.0/24", "masquerade", "comment", `"FOREIGN_CONTROL"`)
		if _, err := native.setup("cake0"); err != nil {
			t.Fatal("legacy native cleanup failed", err)
		}
		before := natTestCommand(t, "nft", "-j", "list", "ruleset")
		if !strings.Contains(before, "FOREIGN_CONTROL") || strings.Contains(before, "eth0@if12") {
			t.Fatal("foreign rule lost or stale native rules survived", before)
		}
		if _, err := native.setup("cake0"); err != nil {
			t.Fatal(err)
		}
		if after := natTestCommand(t, "nft", "-j", "list", "ruleset"); after != before {
			t.Fatal("native repeat modified rule identities")
		}
		proveTraffic(t)
		// Unknown chain ownership/shape must fail before any nft mutation.
		natTestCommand(t, "nft", "add", "table", "ip", "other")
		state, err := native.nftState()
		if err != nil {
			t.Fatal(err)
		}
		for i := range state {
			if state[i].Chain != nil && state[i].Chain.Name == "postrouting" {
				state[i].Chain.Prio = 101
			}
		}
		if _, err := native.nftPlan(state, "eth0", "cake0"); err == nil {
			t.Fatal("incompatible base chain accepted")
		}
	})
}

func TestServerNFTPreservesUnknownExpressions(t *testing.T) {
	system := serverNetwork{}
	var state struct {
		NFTables []serverNFTObject `json:"nftables"`
	}
	err := json.Unmarshal([]byte(`{"nftables":[{"table":{"family":"ip","name":"cake"}},{"chain":{"family":"ip","table":"cake","name":"postrouting","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}},{"rule":{"family":"ip","table":"cake","chain":"postrouting","handle":12,"expr":[{"accept":null}]}}]}`), &state)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := system.nftPlan(state.NFTables, "eth0", "cake0")
	if err != nil || strings.Contains(plan, "handle 12") || strings.Contains(plan, "flush") || strings.Contains(plan, "delete table") {
		t.Fatal("foreign native rule would be removed", plan, err)
	}
}
