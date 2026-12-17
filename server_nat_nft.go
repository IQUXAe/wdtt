package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
)

type serverNFTObject struct {
	Table *struct{ Family, Name string } `json:"table"`
	Chain *struct {
		Family, Table, Name, Type, Hook, Policy string
		Prio                                    int
	} `json:"chain"`
	Rule *struct {
		Family, Table, Chain, Comment string
		Handle                        uint64
		Expr                          []map[string]any
	} `json:"rule"`
}

func (system serverNetwork) nftState() ([]serverNFTObject, error) {
	output, err := system.run("", "nft", "-j", "list", "ruleset")
	if err != nil {
		return nil, err
	}
	var state struct {
		NFTables []serverNFTObject `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(output), &state); err != nil || state.NFTables == nil {
		return nil, errors.New("не удалось разобрать состояние nftables")
	}
	return state.NFTables, nil
}

func nftInterfaceMatch(key, iface string) map[string]any {
	return map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": key}}, "right": iface}}
}

func nftSourceMatch() map[string]any {
	prefix := netip.MustParsePrefix(serverNATSubnet())
	return map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "ip", "field": "saddr"}}, "right": map[string]any{"prefix": map[string]any{"addr": prefix.Addr().String(), "len": float64(prefix.Bits())}}}}
}

func managedNFTExpression(expression []map[string]any, chain, wgIface string) bool {
	if chain == "postrouting" && len(expression) == 3 && reflect.DeepEqual(expression[0], nftSourceMatch()) && reflect.DeepEqual(expression[2], map[string]any{"masquerade": nil}) {
		match, ok := expression[1]["match"].(map[string]any)
		iface, valid := match["right"].(string)
		return ok && valid && iface != "" && reflect.DeepEqual(expression[1], nftInterfaceMatch("oifname", iface))
	}
	return chain == "forward" && len(expression) == 2 && reflect.DeepEqual(expression[1], map[string]any{"accept": nil}) &&
		(reflect.DeepEqual(expression[0], nftInterfaceMatch("iifname", wgIface)) || reflect.DeepEqual(expression[0], nftInterfaceMatch("oifname", wgIface)))
}

type nftChainSpec struct {
	family, chain, kind string
	priority            int
	desired             [][]map[string]any
	text                []string
}

func (system serverNetwork) appendNFTChainPlan(batch *strings.Builder, state []serverNFTObject, plan nftChainSpec, wgIface string) error {
	tableExists, chainExists := false, false
	var all, managed []serverNFTObject
	for _, object := range state {
		if object.Table != nil && object.Table.Family == plan.family && object.Table.Name == "wdtt" {
			tableExists = true
		}
		if chain := object.Chain; chain != nil && chain.Family == plan.family && chain.Table == "wdtt" && chain.Name == plan.chain {
			if chain.Type != plan.kind || chain.Hook != plan.chain || chain.Prio != plan.priority || chain.Policy != "accept" {
				return fmt.Errorf("несовместимая цепочка nft %s/wdtt/%s", plan.family, plan.chain)
			}
			chainExists = true
		}
		if rule := object.Rule; rule != nil && rule.Family == plan.family && rule.Table == "wdtt" && rule.Chain == plan.chain {
			all = append(all, object)
			if (rule.Comment == "" || rule.Comment == serverFirewallComment) && managedNFTExpression(rule.Expr, plan.chain, wgIface) {
				managed = append(managed, object)
			}
		}
	}
	current := tableExists && chainExists && len(managed) == len(plan.desired) && len(all) >= len(plan.desired)
	for i := 0; current && i < len(plan.desired); i++ {
		if !reflect.DeepEqual(all[i].Rule.Expr, plan.desired[i]) || (all[i].Rule.Comment != "" && all[i].Rule.Comment != serverFirewallComment) {
			current = false
		}
	}
	if current {
		return nil
	}
	if !tableExists {
		fmt.Fprintf(batch, "add table %s wdtt\n", plan.family)
	}
	if !chainExists {
		fmt.Fprintf(batch, "add chain %s wdtt %s { type %s hook %s priority %d; policy accept; }\n", plan.family, plan.chain, plan.kind, plan.chain, plan.priority)
	}
	for _, object := range managed {
		if object.Rule.Handle == 0 {
			return errors.New("правило nftables не содержит handle")
		}
		fmt.Fprintf(batch, "delete rule %s wdtt %s handle %d\n", plan.family, plan.chain, object.Rule.Handle)
	}
	for i := len(plan.text) - 1; i >= 0; i-- {
		fmt.Fprintf(batch, "insert rule %s wdtt %s %s comment %q\n", plan.family, plan.chain, plan.text[i], serverFirewallComment)
	}
	return nil
}

func (system serverNetwork) nftPlan(state []serverNFTObject, extIface, wgIface string) (string, error) {
	var batch strings.Builder
	plans := []nftChainSpec{
		{"ip", "postrouting", "nat", 100, [][]map[string]any{{nftSourceMatch(), nftInterfaceMatch("oifname", extIface), {"masquerade": nil}}}, []string{"ip saddr " + serverNATSubnet() + " oifname " + strconv.Quote(extIface) + " masquerade"}},
		{"inet", "forward", "filter", 0, [][]map[string]any{{nftInterfaceMatch("iifname", wgIface), {"accept": nil}}, {nftInterfaceMatch("oifname", wgIface), {"accept": nil}}}, []string{"iifname " + strconv.Quote(wgIface) + " accept", "oifname " + strconv.Quote(wgIface) + " accept"}},
	}
	for _, plan := range plans {
		if err := system.appendNFTChainPlan(&batch, state, plan, wgIface); err != nil {
			return "", err
		}
	}
	return batch.String(), nil
}

func (system serverNetwork) setupNFT(extIface, wgIface string) error {
	state, err := system.nftState()
	if err != nil {
		return err
	}
	batch, err := system.nftPlan(state, extIface, wgIface)
	if err != nil {
		return err
	}
	if batch != "" {
		if _, err := system.run(batch, "nft", "-f", "-"); err != nil {
			return fmt.Errorf("настройка nftables: %w", err)
		}
	}
	state, err = system.nftState()
	if err != nil {
		return err
	}
	remaining, err := system.nftPlan(state, extIface, wgIface)
	if err != nil {
		return err
	}
	if remaining != "" {
		return errors.New("правила nftables не прошли проверку")
	}
	return nil
}
