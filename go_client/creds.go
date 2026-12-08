package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// TurnCredentials stores cached TURN relay credentials for a worker group.
type TurnCredentials struct {
	Username    string
	Password    string
	ServerAddrs []string
	ExpiresAt   time.Time
}

type fetchedTurnCredentials struct {
	Username    string
	Password    string
	ServerAddrs []string
	Lifetime    time.Duration
	Provider    string
}

func cloneStringSlice(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func validateTurnCredentials(username, password string, addresses []string, lifetime time.Duration) (TurnCredentials, error) {
	if len(username) == 0 || len(username) > 4096 || len(password) == 0 || len(password) > 8192 ||
		strings.ContainsAny(username+password, "\r\n\x00") || len(addresses) == 0 || len(addresses) > 32 {
		return TurnCredentials{}, &teamsFailure{"turn", "RESPONSE"}
	}
	for _, address := range addresses {
		host, port, err := net.SplitHostPort(address)
		if strings.HasPrefix(address, "turn:") || strings.HasPrefix(address, "turns:") {
			endpoint, parseErr := parseTURNEndpoint(address)
			host, port, err = endpoint.Host, endpoint.Port, parseErr
			if at := strings.IndexByte(address, '?'); at >= 0 && address[at+1:] != "transport=udp" && address[at+1:] != "transport=tcp" {
				err = errors.New("invalid TURN query")
			}
		}
		p, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || p < 1 || p > 65535 || host == "" || len(host) > 253 || strings.ContainsAny(host, "/\\\r\n\x00@") {
			return TurnCredentials{}, &teamsFailure{"turn", "RESPONSE"}
		}
	}
	if lifetime <= 2*time.Minute || lifetime > 24*time.Hour {
		return TurnCredentials{}, &teamsFailure{"turn", "RESPONSE"}
	}
	return TurnCredentials{
		Username:    username,
		Password:    password,
		ServerAddrs: cloneStringSlice(addresses),
	}, nil
}

// GetCreds fetches guest TURN credentials for the specified worker group via VK Teams.
func GetCreds(ctx context.Context, group int) (string, string, []string, error) {
	if activeTeams == nil {
		return "", "", nil, errors.New("vk-teams provider not initialized")
	}
	fetched, err := activeTeams.fetch(ctx, group)
	if err != nil {
		reportTeamsFailure(err, group)
		return "", "", nil, err
	}
	fmt.Printf("TEAMS_READY|%d\n", group)
	return fetched.Username, fetched.Password, cloneStringSlice(fetched.ServerAddrs), nil
}
