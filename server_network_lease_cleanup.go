package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

// This fingerprint is deliberately conservative. If another manager changes
// interfaces, routes or firewall while Cake runs, never disable its forwarding.
func (system serverNetwork) foreignNetworkFingerprint(backend string) (string, error) {
	var values []string
	interfaces, err := system.interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range interfaces {
		if iface.name != cakeIfaceName {
			values = append(values, fmt.Sprintf("%d:%s", iface.index, iface.name))
		}
	}
	routes, err := system.run("", "ip", "-4", "route", "show", "table", "all")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(routes, "\n") {
		if !strings.Contains(" "+line+" ", " dev "+cakeIfaceName+" ") {
			values = append(values, line)
		}
	}
	firewallValues, err := system.foreignFirewallFingerprint(backend)
	if err != nil {
		return "", err
	}
	values = append(values, firewallValues...)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(values, "\n")))), nil
}

func (system serverNetwork) foreignFirewallFingerprint(backend string) ([]string, error) {
	var values []string
	if backend == "iptables" {
		for _, table := range []string{"filter", "nat", "mangle"} {
			output, err := system.run("", "iptables", "-w", "5", "-t", table, "-S")
			if err != nil {
				if table == "mangle" {
					values = append(values, "mangle/unavailable")
					continue
				}
				return nil, err
			}
			values = append(values, table)
			for _, line := range strings.Split(output, "\n") {
				if !strings.Contains(line, serverFirewallComment) {
					values = append(values, line)
				}
			}
		}
		return values, nil
	}
	state, err := system.nftState()
	if err != nil {
		return nil, err
	}
	for _, object := range state {
		if object.Rule != nil && object.Rule.Comment == serverFirewallComment && object.Rule.Table == "cake" {
			continue
		}
		if (object.Table != nil && object.Table.Name == "cake") || (object.Chain != nil && object.Chain.Table == "cake") {
			continue
		}
		data, err := json.Marshal(object)
		if err != nil {
			return nil, err
		}
		values = append(values, string(data))
	}
	return values, nil
}

func (system serverNetwork) cleanupFirewallLease(state *serverNetworkLease) error {
	if state.Backend == "iptables" {
		for i, rule := range networkRules(state.External, state.InputPorts) {
			if rule == nil || state.Existing[i] {
				continue
			}
			table, chain := networkRuleLocation(i)
			output, err := system.run("", "iptables", "-w", "5", "-t", table, "-S", chain)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(output, "\n") {
				if sameNetworkRule(iptablesRuleWords(line, chain), rule) {
					if _, err := system.run("", "iptables", append([]string{"-w", "5", "-t", table, "-D", chain}, rule...)...); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	objects, err := system.nftState()
	if err != nil {
		return err
	}
	var batch strings.Builder
	for i, expression := range networkNFTExpressions(state.External, state.InputPorts) {
		if expression == nil || state.Existing[i] {
			continue
		}
		for _, object := range objects {
			if r := object.Rule; r != nil && r.Table == "cake" && r.Comment == serverFirewallComment && sameNetworkExpression(r.Expr, expression) {
				family, chain := networkNFTLocation(i)
				if r.Family == family && r.Chain == chain && r.Handle != 0 {
					fmt.Fprintf(&batch, "delete rule %s cake %s handle %d\n", family, chain, r.Handle)
				}
			}
		}
	}
	if batch.Len() != 0 {
		if _, err := system.run(batch.String(), "nft", "-f", "-"); err != nil {
			return err
		}
	}
	return system.removeEmptyNetworkContainers(state)
}

func (system serverNetwork) cleanupOwnedInterface(state *serverNetworkLease) error {
	interfaces, err := system.interfaces()
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.name != cakeIfaceName {
			continue
		}
		link, err := system.run("", "ip", "-j", "link", "show", "dev", cakeIfaceName)
		var identity []struct {
			Index int    `json:"ifindex"`
			Alias string `json:"ifalias"`
		}
		if err != nil || json.Unmarshal([]byte(link), &identity) != nil || len(identity) != 1 || iface.index != state.Interface || identity[0].Index != state.Interface || identity[0].Alias != state.Alias {
			return errors.New("интерфейс cake0 изменён извне; автоматическое удаление остановлено")
		}
		if _, err := system.run("", "ip", "link", "del", "dev", cakeIfaceName); err != nil {
			return err
		}
	}
	return nil
}

func (system serverNetwork) restoreForwardingBaseline(config string, state *serverNetworkLease) error {
	if state.ForwardBefore != "0" {
		return nil
	}
	foreign, err := system.foreignNetworkFingerprint(state.Backend)
	if err != nil {
		return err
	}
	unchanged := foreign == state.Foreign
	for key, before := range state.ConfBefore {
		value, err := system.readFile("/proc/sys/net/ipv4/conf/" + key)
		expected := "1"
		if key == "all/accept_redirects" {
			expected = "0"
		}
		if err != nil || strings.TrimSpace(string(value)) != expected && (!state.Restoring || strings.TrimSpace(string(value)) != before) {
			unchanged = false
		}
	}
	if !unchanged {
		if state.Restoring {
			return errors.New("сеть изменилась во время восстановления IPv4 forwarding; журнал сохранён")
		}
		log.Print("[NAT] IPv4 forwarding сохранён: настройки сети изменены вне Cake")
		return nil
	}
	state.Restoring = true
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := writeSyncedFileAtomically(networkLeasePath(config), data, 0600); err != nil {
		return err
	}
	if err := system.writeFile("/proc/sys/net/ipv4/ip_forward", []byte("0\n"), 0644); err != nil {
		return err
	}
	for key, value := range state.ConfBefore {
		if key == "all/forwarding" {
			continue
		}
		if err := system.writeFile("/proc/sys/net/ipv4/conf/"+key, []byte(value+"\n"), 0644); err != nil {
			return err
		}
	}
	return nil
}

func (system serverNetwork) cleanupNetworkLease(config string, state *serverNetworkLease, stoppingOwner bool) error {
	pid, err := strconv.Atoi(strings.SplitN(state.Process, ":", 2)[0])
	if err != nil {
		return err
	}
	if current := serverProcessIdentity(pid); current != "" && current == state.Process && (!stoppingOwner || current != serverProcessIdentity(os.Getpid())) {
		return errors.New("служба Cake ещё использует сеть")
	}
	if err := system.cleanupFirewallLease(state); err != nil {
		return err
	}
	if err := system.cleanupOwnedInterface(state); err != nil {
		return err
	}
	if err := system.restoreForwardingBaseline(config, state); err != nil {
		return err
	}
	return os.Remove(networkLeasePath(config))
}

func cleanupServerNetwork(config string) error {
	state, err := readServerNetworkLease(config)
	if err != nil || state == nil {
		return err
	}
	return localServerNetwork().cleanupNetworkLease(config, state, false)
}
