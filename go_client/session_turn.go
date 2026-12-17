package main

import (
	"context"
	"fmt"
	"log"
	"net"

	"github.com/pion/turn/v5"
)

type turnSelection struct {
	client   *turn.Client
	relay    net.PacketConn
	endpoint turnEndpoint
	masque   warpMasqueProtocol
}

func acquireSessionTURNRelay(
	ctx context.Context,
	candidates []turnEndpoint,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
	sessionID int,
	preferTURNStream bool,
	autoLease *connectionLease,
) (turnSelection, error) {
	if autoLease != nil {
		return acquireLeasedTURNRelay(ctx, autoLease.path, tp, peer, creds, sessionID)
	}

	directCandidates, masqueCandidates, finalUDPCandidates := turnCandidateStages(candidates, tp.Masque != nil)
	var lastErr error

	for idx, candidate := range directCandidates {
		logDirectTURNCandidate(sessionID, idx, candidate, tp.TLSFrontSNI, preferTURNStream, lastErr)
		tc, relay, err := openTURNAllocation(ctx, candidate, peer, creds, sessionID, tp.TLSFrontSNI, preferTURNStream)
		if err == nil {
			return turnSelection{client: tc, relay: relay, endpoint: candidate}, nil
		}
		lastErr = err
		if isCredentialTURNError(err) {
			return turnSelection{}, err
		}
	}

	if tp.Masque != nil {
		sel, err := acquireMasqueAndFallbackTURN(ctx, masqueCandidates, finalUDPCandidates, tp, peer, creds, sessionID, preferTURNStream, lastErr)
		if err == nil || isCredentialTURNError(err) {
			return sel, err
		}
		lastErr = err
	}

	if lastErr == nil {
		return turnSelection{}, fmt.Errorf("нет разрешённых путей подключения")
	}
	return turnSelection{}, lastErr
}

func acquireLeasedTURNRelay(
	ctx context.Context,
	p connectionPath,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
	sessionID int,
) (turnSelection, error) {
	var (
		tc    *turn.Client
		relay net.PacketConn
		err   error
	)
	if p.masque != "" {
		tc, relay, err = openTURNAllocationOverMasque(ctx, p.endpoint, peer, creds, tp.Masque, p.masque)
	} else {
		tc, relay, err = openTURNAllocation(ctx, p.endpoint, peer, creds, sessionID, p.front, true)
	}
	if err != nil {
		return turnSelection{}, err
	}
	return turnSelection{client: tc, relay: relay, endpoint: p.endpoint, masque: p.masque}, nil
}

func acquireMasqueAndFallbackTURN(
	ctx context.Context,
	masqueCandidates, finalUDPCandidates []turnEndpoint,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
	sessionID int,
	preferTURNStream bool,
	lastErr error,
) (turnSelection, error) {
	log.Printf("[СЕССИЯ #%d] [MASQUE] Прямые TCP/TLS-пути не сработали; пробуем резерв MASQUE: %v", sessionID, lastErr)
	for _, protocol := range tp.Masque.protocolOrder() {
		if tp.NoUDP && protocol == warpMasqueHTTP3 {
			continue
		}
		for _, candidate := range masqueCandidates {
			log.Printf("[СЕССИЯ #%d] [MASQUE] Пробуем TURN %s (%s) внутри CONNECT-IP %s", sessionID, candidate.label(), candidate.address(), protocol)
			tc, relay, err := openTURNAllocationOverMasque(ctx, candidate, peer, creds, tp.Masque, protocol)
			if err == nil {
				tp.Masque.markPreferred(protocol)
				return turnSelection{client: tc, relay: relay, endpoint: candidate, masque: protocol}, nil
			}
			lastErr = err
			log.Printf("[СЕССИЯ #%d] [MASQUE] %s через %s не сработал: %v", sessionID, candidate.label(), protocol, err)
			if isCredentialTURNError(err) {
				return turnSelection{}, err
			}
		}
	}
	for _, candidate := range finalUDPCandidates {
		log.Printf("[СЕССИЯ #%d] [TURN] Последний резерв после MASQUE: %s (%s), после ошибки: %v", sessionID, candidate.label(), candidate.address(), lastErr)
		tc, relay, err := openTURNAllocation(ctx, candidate, peer, creds, sessionID, tp.TLSFrontSNI, preferTURNStream)
		if err == nil {
			return turnSelection{client: tc, relay: relay, endpoint: candidate}, nil
		}
		lastErr = err
		if isCredentialTURNError(err) {
			return turnSelection{}, err
		}
	}
	return turnSelection{}, lastErr
}

func logDirectTURNCandidate(sessionID, idx int, candidate turnEndpoint, frontSNI string, preferStream bool, lastErr error) {
	switch {
	case !preferStream && idx == 0:
		log.Printf("[СЕССИЯ #%d] TURN %s (%s)", sessionID, candidate.label(), candidate.address())
	case !preferStream:
		log.Printf("[СЕССИЯ #%d] [TURN] Резервный путь %s (%s) после ошибки: %v", sessionID, candidate.label(), candidate.address(), lastErr)
	case idx == 0:
		log.Printf("[СЕССИЯ #%d] [TURN] Путь %s (%s), %s", sessionID, candidate.label(), candidate.address(), turnPathSNI(candidate, frontSNI, true))
	default:
		log.Printf("[СЕССИЯ #%d] [TURN] Резервный путь %s (%s), %s, после ошибки: %v", sessionID, candidate.label(), candidate.address(), turnPathSNI(candidate, frontSNI, true), lastErr)
	}
}
