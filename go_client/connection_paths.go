package main

import (
	"context"
	"errors"
	"strings"
)

type connectionPath struct {
	endpoint turnEndpoint
	masque   warpMasqueProtocol
	front    string
}

func (p connectionPath) kind() string {
	if p.masque == warpMasqueHTTP2 {
		return "h2"
	}
	if p.masque == warpMasqueHTTP3 {
		return "h3"
	}
	if p.front != "" {
		return "tls-front"
	}
	return string(p.endpoint.Transport)
}

func (p connectionPath) key() string { return p.endpoint.key() + "|" + p.kind() }

func connectionPaths(endpoints []turnEndpoint, tp *TurnParams, noUDP bool) []connectionPath {
	paths := make([]connectionPath, 0, len(endpoints)*3)
	for _, e := range endpoints {
		if e.Transport == turnTransportUDP {
			continue
		}
		paths = append(paths, connectionPath{endpoint: e})
		if e.Transport == turnTransportTLS && tp.TLSFrontSNI != "" {
			paths = append(paths, connectionPath{endpoint: e, front: tp.TLSFrontSNI})
		}
	}
	if tp.Masque != nil {
		for _, protocol := range []warpMasqueProtocol{warpMasqueHTTP2, warpMasqueHTTP3} {
			if noUDP && protocol == warpMasqueHTTP3 {
				continue
			}
			for _, e := range endpoints {
				if e.Transport != turnTransportUDP {
					paths = append(paths, connectionPath{endpoint: e, masque: protocol})
				}
			}
		}
	}
	if !noUDP {
		for _, e := range endpoints {
			if e.Transport == turnTransportUDP {
				paths = append(paths, connectionPath{endpoint: e})
			}
		}
	}
	// Interleave transport classes so many dead addresses of one class do
	// not consume the complete budget before another transport gets a chance.
	var result []connectionPath
	for round := 0; ; round++ {
		added := false
		for _, kind := range []string{"udp", "tls", "tls-front", "tcp", "h2", "h3"} {
			n := 0
			for _, p := range paths {
				if p.kind() != kind {
					continue
				}
				if n == round {
					result = append(result, p)
					added = true
					break
				}
				n++
			}
		}
		if !added {
			return result
		}
	}
}

func connectionPathFailure(err error) bool {
	if errors.Is(err, errWorkerWakeReauthentication) {
		return false
	}
	if _, limited := workerPolicyLimit(err); limited {
		return false
	}
	if isCredentialTURNError(err) || isTURNCapacityError(err) {
		return false
	}
	if err != nil {
		s := strings.ToUpper(err.Error())
		for _, marker := range []string{"FATAL_AUTH", "FATAL_TRANSPORT", "FLOOD", "CALL_FULL", "INVALID_JOIN_LINK"} {
			if strings.Contains(s, marker) {
				return false
			}
		}
	}
	return true
}

func connectionFailureReason(err error) string {
	if !connectionPathFailure(err) {
		if _, limited := workerPolicyLimit(err); limited {
			return "limit"
		}
		if isTURNCapacityError(err) {
			return "capacity"
		}
		if err != nil && strings.Contains(err.Error(), "FATAL_TRANSPORT") {
			return "protocol"
		}
		return "auth"
	}
	if err == nil {
		return "closed"
	}
	lower := strings.ToLower(err.Error())
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline") {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "interrupted"
	}
	return "network"
}
