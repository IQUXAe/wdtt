package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const serverFirewallComment = "CAKE_MANAGED"

type serverNetworkInterface struct {
	name                  string
	index                 int
	up, loopback, hasIPv4 bool
}

// All effects are explicit so regression tests never touch the host firewall,
// network interfaces or sysctls.
type serverNetwork struct {
	run        func(input, name string, args ...string) (string, error)
	exists     func(string) bool
	interfaces func() ([]serverNetworkInterface, error)
	readFile   func(string) ([]byte, error)
	writeFile  func(string, []byte, os.FileMode) error
}

func serverNetworkCommand(input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s: %w", name, ctx.Err())
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	// In particular, diagnostic stderr must never become an interface name.
	return strings.TrimSpace(string(out)), nil
}

func localServerNetwork() serverNetwork {
	return serverNetwork{
		run: serverNetworkCommand, exists: commandExists,
		readFile: os.ReadFile, writeFile: os.WriteFile,
		interfaces: func() ([]serverNetworkInterface, error) {
			interfaces, err := net.Interfaces()
			if err != nil {
				return nil, err
			}
			result := make([]serverNetworkInterface, 0, len(interfaces))
			for _, iface := range interfaces {
				item := serverNetworkInterface{name: iface.Name, index: iface.Index, up: iface.Flags&net.FlagUp != 0, loopback: iface.Flags&net.FlagLoopback != 0}
				addresses, err := iface.Addrs()
				if err != nil {
					return nil, fmt.Errorf("адреса интерфейса %s: %w", iface.Name, err)
				}
				for _, address := range addresses {
					prefix, err := netip.ParsePrefix(address.String())
					if err == nil && prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() && !prefix.Addr().IsLinkLocalUnicast() {
						item.hasIPv4 = true
					}
				}
				result = append(result, item)
			}
			return result, nil
		},
	}
}

func (system serverNetwork) defaultInterface() (string, error) {
	output, err := system.run("", "ip", "-4", "route", "show", "default")
	if err != nil {
		return "", fmt.Errorf("IPv4-маршрут по умолчанию: %w", err)
	}
	interfaces, err := system.interfaces()
	if err != nil {
		return "", fmt.Errorf("список сетевых интерфейсов: %w", err)
	}
	usable := make(map[string]bool)
	for _, iface := range interfaces {
		if iface.up && !iface.loopback && iface.name != cakeIfaceName {
			usable[iface.name] = true
		}
	}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "dev" && usable[fields[i+1]] {
				return fields[i+1], nil
			}
		}
	}
	if output != "" {
		return "", errors.New("маршрут по умолчанию не содержит доступного внешнего интерфейса")
	}
	// During container startup a route may not exist yet. Use actual kernel
	// names, never the human-readable name@peer from `ip link`. Refuse to guess
	// when several IPv4 interfaces are available.
	var candidate string
	for _, iface := range interfaces {
		if !usable[iface.name] || !iface.hasIPv4 {
			continue
		}
		if candidate != "" {
			return "", errors.New("нет IPv4-маршрута по умолчанию и внешний интерфейс неоднозначен")
		}
		candidate = iface.name
	}
	if candidate == "" {
		return "", errors.New("внешний IPv4-интерфейс ещё не готов")
	}
	return candidate, nil
}

func getDefaultInterface() string {
	iface, _ := localServerNetwork().defaultInterface()
	return iface
}

func (system serverNetwork) enableForwarding() error {
	const path = "/proc/sys/net/ipv4/ip_forward"
	value, err := system.readFile(path)
	if err != nil {
		return fmt.Errorf("проверка IPv4 forwarding: %w", err)
	}
	// An LXC may expose an already enabled, read-only sysctl.
	if strings.TrimSpace(string(value)) == "1" {
		return nil
	}
	if err := system.writeFile(path, []byte("1\n"), 0644); err != nil {
		return fmt.Errorf("включение IPv4 forwarding: %w", err)
	}
	value, err = system.readFile(path)
	if err != nil || strings.TrimSpace(string(value)) != "1" {
		return errors.New("IPv4 forwarding не включился")
	}
	return nil
}

func serverNATSubnet() string { return netip.MustParsePrefix(cakeServerCIDR).Masked().String() }

func (system serverNetwork) setup(wgIface string) (string, error) {
	extIface, err := system.defaultInterface()
	if err != nil {
		return "", err
	}
	backend := "iptables"
	if !system.exists(backend) {
		backend = "nft"
		if !system.exists(backend) {
			return "", errors.New("нет iptables/nft")
		}
	}
	return system.setupForExternal(wgIface, extIface, backend)
}

func (system serverNetwork) setupForExternal(wgIface, extIface, backend string) (string, error) {
	if err := system.enableForwarding(); err != nil {
		return "", err
	}
	log.Printf("[NAT] Внешний: %s", extIface)
	var err error
	if backend == "iptables" {
		err = system.setupIPTables(extIface, wgIface)
	} else {
		err = system.setupNFT(extIface, wgIface)
	}
	if err != nil {
		return "", err
	}
	return "MASQUERADE " + backend + " ✅", nil
}

func setupFullConeNAT(wgIface string) error {
	natType = "NAT не настроен"
	system := localServerNetwork()
	external, err := system.defaultInterface()
	if err != nil {
		return err
	}
	backend := "iptables"
	if !system.exists(backend) {
		backend = "nft"
	}
	if err := system.checkpointNetwork(serverNetworkConfigDir, external, backend); err != nil {
		return fmt.Errorf("страховочный журнал сети: %w", err)
	}
	result, err := system.setupForExternal(wgIface, external, backend)
	if err == nil {
		err = system.setupServerInput(backend, serverNetworkInputPorts)
	}
	if err == nil {
		state, readErr := readServerNetworkLease(serverNetworkConfigDir)
		if readErr != nil || state == nil {
			return errors.New("сетевой журнал изменён во время запуска")
		}
		if !state.SkipMSS {
			if mssErr := system.setupServerMSS(backend); mssErr != nil {
				log.Print("[NAT] TCP MSS clamping недоступен: ", mssErr)
			}
		}
	}
	if err != nil {
		natType += ": " + err.Error()
		log.Printf("[NAT] %s", natType)
		return err
	}
	natType = result
	log.Printf("[NAT] Режим: %s", natType)
	return nil
}

func iptablesRuleWords(line, chain string) []string {
	words := strings.Fields(line)
	if len(words) < 2 || words[0] != "-A" || words[1] != chain {
		return nil
	}
	for i, word := range words {
		if value, err := strconv.Unquote(word); err == nil {
			words[i] = value
		}
	}
	return words[2:]
}

func managedIPTablesRule(rule []string, chain, wgIface string) bool {
	if chain == "POSTROUTING" {
		if len(rule) != 10 || rule[0] != "-s" || rule[2] != "-o" || rule[3] == "" ||
			!reflect.DeepEqual(rule[4:], []string{"-m", "comment", "--comment", serverFirewallComment, "-j", "MASQUERADE"}) {
			return false
		}
		prefix, err := netip.ParsePrefix(rule[1])
		return err == nil && prefix.Masked().String() == serverNATSubnet()
	}
	return len(rule) == 8 && (rule[0] == "-i" || rule[0] == "-o") && rule[1] == wgIface &&
		reflect.DeepEqual(rule[2:], []string{"-m", "comment", "--comment", serverFirewallComment, "-j", "ACCEPT"})
}

func iptablesChainState(output, chain, wgIface string) (all, managed [][]string) {
	for _, line := range strings.Split(output, "\n") {
		if rule := iptablesRuleWords(line, chain); rule != nil {
			all = append(all, rule)
			if managedIPTablesRule(rule, chain, wgIface) {
				managed = append(managed, rule)
			}
		}
	}
	return
}

func firewallRulesCurrent(all, managed, desired [][]string) bool {
	return len(all) >= len(desired) && len(managed) == len(desired) && reflect.DeepEqual(all[:len(desired)], desired)
}

func iptablesRestoreWords(words []string) string {
	quoted := make([]string, len(words))
	for i, word := range words {
		quoted[i] = word
		if strings.IndexFunc(word, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_./:@+-", r)
		}) >= 0 {
			quoted[i] = strconv.Quote(word)
		}
	}
	return strings.Join(quoted, " ")
}

func (system serverNetwork) setupIPTables(extIface, wgIface string) error {
	comment := []string{"-m", "comment", "--comment", serverFirewallComment}
	nat := append([]string{"-s", serverNATSubnet(), "-o", extIface}, comment...)
	nat = append(nat, "-j", "MASQUERADE")
	inbound := append([]string{"-i", wgIface}, comment...)
	inbound = append(inbound, "-j", "ACCEPT")
	outbound := append([]string{"-o", wgIface}, comment...)
	outbound = append(outbound, "-j", "ACCEPT")
	for _, plan := range []struct {
		table, chain string
		desired      [][]string
	}{{"nat", "POSTROUTING", [][]string{nat}}, {"filter", "FORWARD", [][]string{inbound, outbound}}} {
		base := []string{"-w", "5", "-t", plan.table}
		output, err := system.run("", "iptables", append(base, "-S", plan.chain)...)
		if err != nil {
			return fmt.Errorf("проверка %s/%s: %w", plan.table, plan.chain, err)
		}
		all, managed := iptablesChainState(output, plan.chain, wgIface)
		if !firewallRulesCurrent(all, managed, plan.desired) {
			// Delete by exact specification, never by shifting rule numbers. Only
			// our subnet/tag/target or our exact cake0 permits are recognized.
			var commands [][]string
			for _, rule := range managed {
				commands = append(commands, append([]string{"-D", plan.chain}, rule...))
			}
			for i := len(plan.desired) - 1; i >= 0; i-- {
				commands = append(commands, append([]string{"-I", plan.chain, "1"}, plan.desired[i]...))
			}
			if system.exists("iptables-restore") {
				var batch strings.Builder
				fmt.Fprintf(&batch, "*%s\n", plan.table)
				for _, command := range commands {
					batch.WriteString(iptablesRestoreWords(command) + "\n")
				}
				batch.WriteString("COMMIT\n")
				_, err = system.run(batch.String(), "iptables-restore", "-w", "5", "--noflush")
			} else {
				// Minimal installations without restore can still configure NAT.
				// A failure is fatal and the service's next startup repairs it.
				for _, command := range commands {
					if _, err = system.run("", "iptables", append(base, command...)...); err != nil {
						break
					}
				}
			}
			if err != nil {
				return fmt.Errorf("настройка %s/%s: %w", plan.table, plan.chain, err)
			}
		}
		output, err = system.run("", "iptables", append(base, "-S", plan.chain)...)
		if err != nil {
			return err
		}
		all, managed = iptablesChainState(output, plan.chain, wgIface)
		if !firewallRulesCurrent(all, managed, plan.desired) {
			return fmt.Errorf("правила %s/%s не прошли проверку", plan.table, plan.chain)
		}
	}
	return nil
}
