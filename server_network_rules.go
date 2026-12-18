package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func networkRules(external string, ports [2]int) [][]string {
	comment := []string{"-m", "comment", "--comment", serverFirewallComment}
	rules := make([][]string, 7)
	rules[0] = append(append([]string{"-s", serverNATSubnet(), "-o", external}, comment...), "-j", "MASQUERADE")
	rules[1] = append(append([]string{"-i", cakeIfaceName}, comment...), "-j", "ACCEPT")
	rules[2] = append(append([]string{"-o", cakeIfaceName}, comment...), "-j", "ACCEPT")
	if ports != [2]int{} {
		for i, port := range ports {
			if port <= 0 {
				continue
			}
			rules[3+i] = append(append([]string{"-p", "udp", "--dport", strconv.Itoa(port)}, comment...), "-j", "ACCEPT")
		}
	}
	for i, direction := range []string{"-s", "-d"} {
		rule := []string{direction, serverNATSubnet(), "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN"}
		rules[5+i] = append(append(rule, comment...), "-j", "TCPMSS", "--clamp-mss-to-pmtu")
	}
	return rules
}

func networkNFTExpressions(external string, ports [2]int) [][]map[string]any {
	rules := make([][]map[string]any, 7)
	rules[0] = []map[string]any{nftSourceMatch(), nftInterfaceMatch("oifname", external), {"masquerade": nil}}
	rules[1] = []map[string]any{nftInterfaceMatch("iifname", cakeIfaceName), {"accept": nil}}
	rules[2] = []map[string]any{nftInterfaceMatch("oifname", cakeIfaceName), {"accept": nil}}
	if ports != [2]int{} {
		for i, port := range ports {
			if port <= 0 {
				continue
			}
			rules[3+i] = []map[string]any{{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "udp", "field": "dport"}}, "right": float64(port)}}, {"accept": nil}}
		}
	}
	for i, field := range []string{"saddr", "daddr"} {
		source := nftSourceMatch()
		source["match"].(map[string]any)["left"] = map[string]any{"payload": map[string]any{"protocol": "ip", "field": field}}
		rules[5+i] = []map[string]any{source,
			{"match": map[string]any{"op": "in", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "flags"}}, "right": "syn"}},
			{"mangle": map[string]any{"key": map[string]any{"tcp option": map[string]any{"name": "maxseg", "field": "size"}}, "value": map[string]any{"rt": map[string]any{"key": "mtu"}}}}}
	}
	return rules
}

func networkRuleLocation(index int) (string, string) {
	if index >= 5 {
		return "mangle", "FORWARD"
	}
	if index == 0 {
		return "nat", "POSTROUTING"
	}
	if index >= 3 {
		return "filter", "INPUT"
	}
	return "filter", "FORWARD"
}

func networkNFTLocation(index int) (string, string) {
	if index >= 5 {
		return "inet", "mss"
	}
	if index == 0 {
		return "ip", "postrouting"
	}
	if index >= 3 {
		return "inet", "input"
	}
	return "inet", "forward"
}

func sameNetworkRule(a, b []string) bool {
	normalize := func(words []string) string {
		var out []string
		udp := false
		for i := 0; i < len(words); i++ {
			if words[i] == "-p" && i+1 < len(words) && words[i+1] == "udp" {
				udp = true
			}
			if udp && words[i] == "-m" && i+1 < len(words) && words[i+1] == "udp" {
				i++
				continue
			}
			out = append(out, words[i])
		}
		return strings.Join(out, "\x00")
	}
	return normalize(a) == normalize(b)
}

func sameNetworkExpression(a, b []map[string]any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (system serverNetwork) setupServerInputIPTables(ports [2]int) error {
	for _, rule := range networkRules("unused", ports)[3:5] {
		if rule == nil {
			continue
		}
		output, err := system.run("", "iptables", "-w", "5", "-S", "INPUT")
		if err != nil {
			return err
		}
		found := false
		for _, line := range strings.Split(output, "\n") {
			if sameNetworkRule(iptablesRuleWords(line, "INPUT"), rule) {
				found = true
			}
		}
		if !found {
			if _, err := system.run("", "iptables", append([]string{"-w", "5", "-I", "INPUT", "1"}, rule...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

func (system serverNetwork) setupServerInput(backend string, ports [2]int) error {
	if ports == [2]int{} {
		return nil
	}
	if backend == "iptables" {
		return system.setupServerInputIPTables(ports)
	}
	objects, err := system.nftState()
	if err != nil {
		return err
	}
	chain := false
	for _, object := range objects {
		if c := object.Chain; c != nil && c.Family == "inet" && c.Table == "cake" && c.Name == "input" {
			if c.Type != "filter" || c.Hook != "input" || c.Prio != 0 || c.Policy != "accept" {
				return errors.New("несовместимая цепочка nft inet/cake/input")
			}
			chain = true
		}
	}
	var batch strings.Builder
	if !chain {
		batch.WriteString("add chain inet cake input { type filter hook input priority 0; policy accept; }\n")
	}
	for i, expression := range networkNFTExpressions("unused", ports)[3:5] {
		if expression == nil {
			continue
		}
		found := false
		for _, object := range objects {
			if r := object.Rule; r != nil && r.Family == "inet" && r.Table == "cake" && r.Chain == "input" && (r.Comment == "" || r.Comment == serverFirewallComment) && sameNetworkExpression(r.Expr, expression) {
				found = true
			}
		}
		if !found {
			fmt.Fprintf(&batch, "insert rule inet cake input udp dport %d accept comment %q\n", ports[i], serverFirewallComment)
		}
	}
	if batch.Len() != 0 {
		_, err = system.run(batch.String(), "nft", "-f", "-")
	}
	return err
}

// Keep Android's scoped MSS adjustment without leaving untracked firewall rules.
func (system serverNetwork) setupServerMSS(backend string) error {
	if backend == "iptables" {
		for _, rule := range networkRules("unused", [2]int{})[5:] {
			output, err := system.run("", "iptables", "-w", "5", "-t", "mangle", "-S", "FORWARD")
			if err != nil {
				return err
			}
			found := false
			for _, line := range strings.Split(output, "\n") {
				if sameNetworkRule(iptablesRuleWords(line, "FORWARD"), rule) {
					found = true
				}
			}
			if !found {
				if _, err := system.run("", "iptables", append([]string{"-w", "5", "-t", "mangle", "-I", "FORWARD", "1"}, rule...)...); err != nil {
					return err
				}
			}
		}
		return nil
	}
	objects, err := system.nftState()
	if err != nil {
		return err
	}
	chain := false
	for _, object := range objects {
		if c := object.Chain; c != nil && c.Family == "inet" && c.Table == "cake" && c.Name == "mss" {
			if c.Type != "filter" || c.Hook != "forward" || c.Prio != -150 || c.Policy != "accept" {
				return errors.New("несовместимая цепочка nft inet/cake/mss")
			}
			chain = true
		}
	}
	var batch strings.Builder
	if !chain {
		batch.WriteString("add chain inet cake mss { type filter hook forward priority -150; policy accept; }\n")
	}
	for i, expression := range networkNFTExpressions("unused", [2]int{})[5:] {
		found := false
		for _, object := range objects {
			if r := object.Rule; r != nil && r.Family == "inet" && r.Table == "cake" && r.Chain == "mss" && (r.Comment == "" || r.Comment == serverFirewallComment) && sameNetworkExpression(r.Expr, expression) {
				found = true
			}
		}
		if !found {
			field := "saddr"
			if i == 1 {
				field = "daddr"
			}
			fmt.Fprintf(&batch, "insert rule inet cake mss ip %s %s tcp flags syn tcp option maxseg size set rt mtu comment %q\n", field, serverNATSubnet(), serverFirewallComment)
		}
	}
	if batch.Len() != 0 {
		_, err = system.run(batch.String(), "nft", "-f", "-")
	}
	return err
}

func (system serverNetwork) removeEmptyNetworkContainers(state *serverNetworkLease) error {
	objects, err := system.nftState()
	if err != nil {
		return err
	}
	if err := system.deleteEmptyNFTChains(state, objects); err != nil {
		return err
	}
	for i, family := range []string{"ip", "inet"} {
		if !state.CreatedNFT[i] {
			continue
		}
		if err := system.deleteEmptyNFTTableIfUnused(family); err != nil {
			return err
		}
	}
	return nil
}

func (system serverNetwork) deleteEmptyNFTChains(state *serverNetworkLease, objects []serverNFTObject) error {
	for i, pair := range [][2]string{{"ip", "postrouting"}, {"inet", "forward"}, {"inet", "input"}, {"inet", "mss"}} {
		if !state.CreatedNFT[i+2] {
			continue
		}
		present, empty := false, true
		for _, object := range objects {
			if c := object.Chain; c != nil && c.Family == pair[0] && c.Table == "cake" && c.Name == pair[1] {
				present = true
			}
			if r := object.Rule; r != nil && r.Family == pair[0] && r.Table == "cake" && r.Chain == pair[1] {
				empty = false
			}
		}
		if present && empty {
			if _, err := system.run("", "nft", "delete", "chain", pair[0], "cake", pair[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (system serverNetwork) deleteEmptyNFTTableIfUnused(family string) error {
	// Read the complete object list, including sets/maps unknown to the
	// server's rule inspector. An administrator's set must preserve its table.
	current, err := system.nftState()
	if err != nil {
		return err
	}
	present := false
	for _, object := range current {
		if t := object.Table; t != nil && t.Family == family && t.Name == "cake" {
			present = true
		}
	}
	if !present {
		return nil
	}
	raw, err := system.run("", "nft", "-j", "list", "table", family, "cake")
	if err != nil {
		return err
	}
	var table struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(raw), &table); err != nil {
		return err
	}
	empty, count := true, 0
	for _, object := range table.Objects {
		for key := range object {
			switch key {
			case "metainfo":
			case "table":
				count++
			default:
				empty = false
			}
		}
	}
	if empty && count == 1 {
		if _, err := system.run("", "nft", "delete", "table", family, "cake"); err != nil {
			return err
		}
	}
	return nil
}
