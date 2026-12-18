package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const serverNetworkStateName = ".network-state.json"

var serverNetworkConfigDir = "/etc/cake"
var serverNetworkInputPorts [2]int
var networkInterfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:@+-]{1,15}$`)

type serverNetworkLease struct {
	Format        int               `json:"format"`
	Process       string            `json:"process"`
	Backend       string            `json:"backend"`
	External      string            `json:"external"`
	Interface     int               `json:"interface_index"`
	Alias         string            `json:"interface_alias"`
	Existing      [7]bool           `json:"existing_rules"`
	InputPorts    [2]int            `json:"input_ports"`
	CreatedNFT    [6]bool           `json:"created_nft_containers"`
	ForwardBefore string            `json:"forward_before"`
	ConfBefore    map[string]string `json:"conf_before"`
	Foreign       string            `json:"foreign_network"`
	Restoring     bool              `json:"restoring_forwarding,omitempty"`
	SkipMSS       bool              `json:"skip_mss,omitempty"`
}

func ensureServerInterfaceAvailable() error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.Name == cakeIfaceName {
			return errors.New("интерфейс cake0 уже существует; неизвестный интерфейс не удаляется")
		}
	}
	return nil
}

func serverProcessIdentity(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	end := strings.LastIndex(string(data), ") ")
	if end < 0 {
		return ""
	}
	fields := strings.Fields(string(data)[end+2:])
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(fields) <= 19 {
		return ""
	}
	return fmt.Sprintf("%d:%s:%s", pid, fields[19], strings.TrimSpace(string(boot)))
}

func networkLeasePath(config string) string { return filepath.Join(config, serverNetworkStateName) }

func validateLeaseDir(config string) error {
	abs, err := filepath.Abs(config)
	if err != nil {
		return err
	}
	realPath, err := filepath.EvalSymlinks(abs)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil || realPath != abs {
		return errors.New("небезопасный каталог сетевого журнала Cake")
	}
	directory, err := os.Stat(abs)
	if err != nil {
		return err
	}
	owner, ok := directory.Sys().(*syscall.Stat_t)
	if !ok || !directory.IsDir() || directory.Mode().Perm()&0022 != 0 || int(owner.Uid) != os.Geteuid() {
		return errors.New("небезопасные права каталога сетевого журнала Cake")
	}
	return nil
}

func validateLeaseFields(state *serverNetworkLease) error {
	if state.Format != 1 || (state.Backend != "iptables" && state.Backend != "nft") || !networkInterfaceName.MatchString(state.External) ||
		state.Interface <= 0 || !regexp.MustCompile(`^cake-net:[0-9a-f]{32}$`).MatchString(state.Alias) ||
		!regexp.MustCompile(`^[0-9]+:[0-9]+:[0-9a-f-]+$`).MatchString(state.Process) ||
		(state.ForwardBefore != "0" && state.ForwardBefore != "1") || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(state.Foreign) {
		return errors.New("неподдерживаемый журнал сетевого состояния Cake")
	}
	for key, value := range state.ConfBefore {
		parts := strings.Split(key, "/")
		if len(parts) != 2 || !networkInterfaceName.MatchString(parts[0]) ||
			(parts[1] != "forwarding" && key != "all/accept_redirects") || (value != "0" && value != "1") {
			return errors.New("неподдерживаемый сетевой параметр в журнале Cake")
		}
	}
	if state.ForwardBefore == "0" && (state.ConfBefore["all/forwarding"] != "0" || state.ConfBefore["default/forwarding"] == "" || state.ConfBefore["all/accept_redirects"] == "") {
		return errors.New("неполное исходное состояние IPv4 forwarding")
	}
	if state.InputPorts != [2]int{} && (state.InputPorts[0] < 1 || state.InputPorts[0] > 65535 || state.InputPorts[1] < 1 || state.InputPorts[1] > 65535 || state.InputPorts[0] == state.InputPorts[1]) {
		return errors.New("неподдерживаемые порты в журнале Cake")
	}
	return nil
}

func readServerNetworkLease(config string) (*serverNetworkLease, error) {
	if err := validateLeaseDir(config); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	path := networkLeasePath(config)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Nlink != 1 || int(stat.Uid) != os.Geteuid() || info.Size() > 16384 {
		return nil, errors.New("небезопасный журнал сетевого состояния Cake")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var state serverNetworkLease
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("лишние данные в сетевом журнале Cake")
	}
	if err := validateLeaseFields(&state); err != nil {
		return nil, err
	}
	return &state, nil
}

func (system serverNetwork) updateSameProcessLease(config string, previous *serverNetworkLease, identity, external, backend string) error {
	if previous.Process != identity {
		return errors.New("найден незавершённый сетевой журнал; сначала выполните безопасное восстановление")
	}
	if previous.External != external || previous.Backend != backend {
		return errors.New("сеть изменилась во время запуска Cake")
	}
	interfaces, err := system.interfaces()
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.name == cakeIfaceName {
			previous.Interface = iface.index
		}
	}
	data, err := json.Marshal(previous)
	if err != nil {
		return err
	}
	if err := writeSyncedFileAtomically(networkLeasePath(config), data, 0600); err != nil {
		return err
	}
	_, err = system.run("", "ip", "link", "set", "dev", cakeIfaceName, "alias", previous.Alias)
	return err
}

func (system serverNetwork) captureForwardingBaseline(state *serverNetworkLease, interfaces []serverNetworkInterface) error {
	forward, err := system.readFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return err
	}
	state.ForwardBefore = strings.TrimSpace(string(forward))
	if state.ForwardBefore != "0" && state.ForwardBefore != "1" {
		return errors.New("неизвестное состояние IPv4 forwarding")
	}
	if state.ForwardBefore != "0" {
		return nil
	}
	for _, name := range []string{"all", "default"} {
		data, err := system.readFile("/proc/sys/net/ipv4/conf/" + name + "/forwarding")
		if err != nil {
			return err
		}
		state.ConfBefore[name+"/forwarding"] = strings.TrimSpace(string(data))
	}
	for _, iface := range interfaces {
		if iface.name == cakeIfaceName {
			continue
		}
		data, err := system.readFile("/proc/sys/net/ipv4/conf/" + iface.name + "/forwarding")
		if err != nil {
			return err
		}
		state.ConfBefore[iface.name+"/forwarding"] = strings.TrimSpace(string(data))
	}
	data, err := system.readFile("/proc/sys/net/ipv4/conf/all/accept_redirects")
	if err != nil {
		return err
	}
	state.ConfBefore["all/accept_redirects"] = strings.TrimSpace(string(data))
	return nil
}

func (system serverNetwork) captureExistingRulesState(state *serverNetworkLease, external, backend string) error {
	if backend == "iptables" {
		for i, rule := range networkRules(external, state.InputPorts) {
			if rule == nil {
				continue
			}
			if i >= 5 && state.SkipMSS {
				state.Existing[i] = true
				continue
			}
			table, chain := networkRuleLocation(i)
			output, err := system.run("", "iptables", "-w", "5", "-t", table, "-S", chain)
			if err != nil {
				if i >= 5 {
					state.SkipMSS = true
					state.Existing[5], state.Existing[6] = true, true
					continue
				}
				return err
			}
			for _, line := range strings.Split(output, "\n") {
				if sameNetworkRule(iptablesRuleWords(line, chain), rule) {
					state.Existing[i] = true
				}
			}
		}
		return nil
	}
	objects, err := system.nftState()
	if err != nil {
		return err
	}
	state.CreatedNFT = [6]bool{true, true, true, true, state.InputPorts != [2]int{}, true}
	markPreexistingNFTContainers(state, objects)
	for i, expression := range networkNFTExpressions(external, state.InputPorts) {
		if expression == nil {
			continue
		}
		family, chain := networkNFTLocation(i)
		for _, object := range objects {
			if r := object.Rule; r != nil && r.Family == family && r.Chain == chain && r.Table == "cake" && (r.Comment == "" || r.Comment == serverFirewallComment) && sameNetworkExpression(r.Expr, expression) {
				state.Existing[i] = true
			}
		}
	}
	return nil
}

func markPreexistingNFTContainers(state *serverNetworkLease, objects []serverNFTObject) {
	for _, object := range objects {
		if t := object.Table; t != nil && t.Name == "cake" {
			if t.Family == "ip" {
				state.CreatedNFT[0] = false
			} else if t.Family == "inet" {
				state.CreatedNFT[1] = false
			}
		}
		if c := object.Chain; c != nil && c.Table == "cake" {
			switch {
			case c.Family == "ip" && c.Name == "postrouting":
				state.CreatedNFT[2] = false
			case c.Family == "inet" && c.Name == "forward":
				state.CreatedNFT[3] = false
			case c.Family == "inet" && c.Name == "input":
				state.CreatedNFT[4] = false
			case c.Family == "inet" && c.Name == "mss":
				state.CreatedNFT[5] = false
			}
		}
	}
}

func (system serverNetwork) checkpointNetwork(config, external, backend string) error {
	previous, err := readServerNetworkLease(config)
	if err != nil {
		return err
	}
	identity := serverProcessIdentity(os.Getpid())
	if previous != nil {
		return system.updateSameProcessLease(config, previous, identity, external, backend)
	}
	state := serverNetworkLease{Format: 1, Process: identity, Backend: backend, External: external, InputPorts: serverNetworkInputPorts, ConfBefore: map[string]string{}}
	interfaces, err := system.interfaces()
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.name == cakeIfaceName {
			state.Interface = iface.index
		}
	}
	if state.Interface == 0 {
		return errors.New("интерфейс Cake не найден перед настройкой сети")
	}
	if err := system.captureForwardingBaseline(&state, interfaces); err != nil {
		return err
	}
	if state.Foreign, err = system.foreignNetworkFingerprint(backend); err != nil {
		return err
	}
	if err := system.captureExistingRulesState(&state, external, backend); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	state.Alias = "cake-net:" + hex.EncodeToString(nonce[:])
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := writeSyncedFileAtomically(networkLeasePath(config), data, 0600); err != nil {
		return err
	}
	_, err = system.run("", "ip", "link", "set", "dev", cakeIfaceName, "alias", state.Alias)
	return err
}
