package proto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	DefaultDNS       = "1.1.1.1"
	DefaultMTU       = 1280
	MinMTU           = 1280
	MaxMTU           = 1500
	DefaultKeepalive = 25
	wgKeyLen         = 32
)

// ClientProfile describes a static Xray-style WDTT client configuration.
type ClientProfile struct {
	Host             string
	Port             int
	ObfsKey          string
	ServerPublicKey  string
	ClientPrivateKey string
	Address          string
	DNS              string
	MTU              int
	Name             string
}

// ValidateWGKey decodes a 32-byte WireGuard Curve25519 key encoded in base64.
func ValidateWGKey(encoded string) ([]byte, error) {
	clean := strings.TrimSpace(encoded)
	if clean == "" {
		return nil, errors.New("empty WireGuard key")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(clean)
		if err == nil && len(raw) == wgKeyLen {
			return raw, nil
		}
	}
	return nil, errors.New("invalid WireGuard key: expected 32-byte base64")
}

// NormalizeClientAddress validates an IPv4 /32 address (with or without /32 suffix)
// and returns it in canonical "<ipv4>/32" form.
func NormalizeClientAddress(addr string) (string, error) {
	clean := strings.TrimSpace(addr)
	if clean == "" {
		return "", errors.New("empty client address")
	}
	if strings.Contains(clean, "/") {
		ip, ipNet, err := net.ParseCIDR(clean)
		if err != nil {
			return "", fmt.Errorf("invalid client CIDR: %w", err)
		}
		v4 := ip.To4()
		ones, bits := ipNet.Mask.Size()
		if v4 == nil || bits != 32 || ones != 32 {
			return "", errors.New("client address must be an IPv4 /32 address")
		}
		return v4.String() + "/32", nil
	}
	ip := net.ParseIP(clean).To4()
	if ip == nil {
		return "", errors.New("client address must be an IPv4 address")
	}
	return ip.String() + "/32", nil
}

func normalizeHost(host string) (string, error) {
	clean := strings.TrimSpace(host)
	clean = strings.TrimSuffix(clean, ".")
	if clean == "" {
		return "", errors.New("empty server host")
	}
	if strings.ContainsAny(clean, " \t\r\n/@?#[]") {
		return "", errors.New("invalid server host")
	}
	if ip := net.ParseIP(clean); ip != nil {
		v4 := ip.To4()
		if v4 == nil {
			return "", errors.New("server IP must be IPv4")
		}
		return v4.String(), nil
	}
	if strings.Contains(clean, ":") {
		return "", errors.New("server host must not contain ':'")
	}
	return clean, nil
}

// Normalized validates all fields and returns a canonical ClientProfile.
func (p ClientProfile) Normalized() (ClientProfile, error) {
	host, err := normalizeHost(p.Host)
	if err != nil {
		return ClientProfile{}, err
	}
	if p.Port < 1 || p.Port > 65535 {
		return ClientProfile{}, errors.New("port must be between 1 and 65535")
	}
	obfsRaw, err := ParseObfsKey(p.ObfsKey)
	if err != nil {
		return ClientProfile{}, err
	}
	srvPubRaw, err := ValidateWGKey(p.ServerPublicKey)
	if err != nil {
		return ClientProfile{}, fmt.Errorf("server public key: %w", err)
	}
	cliPrivRaw, err := ValidateWGKey(p.ClientPrivateKey)
	if err != nil {
		return ClientProfile{}, fmt.Errorf("client private key: %w", err)
	}
	addr, err := NormalizeClientAddress(p.Address)
	if err != nil {
		return ClientProfile{}, err
	}
	dns := strings.TrimSpace(p.DNS)
	if dns == "" {
		dns = DefaultDNS
	}
	mtu := p.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < MinMTU || mtu > MaxMTU {
		return ClientProfile{}, fmt.Errorf("mtu must be between %d and %d", MinMTU, MaxMTU)
	}
	return ClientProfile{
		Host:             host,
		Port:             p.Port,
		ObfsKey:          base64.RawURLEncoding.EncodeToString(obfsRaw),
		ServerPublicKey:  base64.StdEncoding.EncodeToString(srvPubRaw),
		ClientPrivateKey: base64.StdEncoding.EncodeToString(cliPrivRaw),
		Address:          addr,
		DNS:              dns,
		MTU:              mtu,
		Name:             strings.TrimSpace(p.Name),
	}, nil
}

// FormatLink serializes a ClientProfile into a wdtt:// URI.
func FormatLink(p ClientProfile) (string, error) {
	norm, err := p.Normalized()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("pk", norm.ServerPublicKey)
	q.Set("sk", norm.ClientPrivateKey)
	q.Set("addr", norm.Address)
	q.Set("dns", norm.DNS)
	q.Set("mtu", strconv.Itoa(norm.MTU))

	u := &url.URL{
		Scheme:   "wdtt",
		User:     url.User(norm.ObfsKey),
		Host:     net.JoinHostPort(norm.Host, strconv.Itoa(norm.Port)),
		RawQuery: q.Encode(),
		Fragment: norm.Name,
	}
	return u.String(), nil
}

// ParseLink parses and validates a wdtt:// URI into a canonical ClientProfile.
func ParseLink(raw string) (ClientProfile, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return ClientProfile{}, errors.New("empty wdtt link")
	}
	u, err := url.Parse(clean)
	if err != nil {
		return ClientProfile{}, fmt.Errorf("parse wdtt link: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "wdtt") {
		return ClientProfile{}, errors.New("unsupported link scheme: expected wdtt://")
	}
	if u.User == nil || u.User.Username() == "" {
		return ClientProfile{}, errors.New("missing obfs key in wdtt link")
	}
	host := u.Hostname()
	portText := u.Port()
	if host == "" || portText == "" {
		return ClientProfile{}, errors.New("wdtt link must include host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return ClientProfile{}, errors.New("invalid port in wdtt link")
	}
	q := u.Query()
	mtu := 0
	if mtuStr := strings.TrimSpace(q.Get("mtu")); mtuStr != "" {
		parsedMTU, err := strconv.Atoi(mtuStr)
		if err != nil {
			return ClientProfile{}, errors.New("invalid mtu in wdtt link")
		}
		mtu = parsedMTU
	}
	profile := ClientProfile{
		Host:             host,
		Port:             port,
		ObfsKey:          u.User.Username(),
		ServerPublicKey:  q.Get("pk"),
		ClientPrivateKey: q.Get("sk"),
		Address:          q.Get("addr"),
		DNS:              q.Get("dns"),
		MTU:              mtu,
		Name:             u.Fragment,
	}
	return profile.Normalized()
}

// BuildWireGuardConfig renders a standard WireGuard configuration pointing at the local client UDP relay.
func BuildWireGuardConfig(p ClientProfile, localPort string) string {
	dns := strings.TrimSpace(p.DNS)
	if dns == "" {
		dns = DefaultDNS
	}
	mtu := p.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	addr, err := NormalizeClientAddress(p.Address)
	if err != nil {
		addr = strings.TrimSpace(p.Address)
	}
	port := strings.TrimSpace(localPort)
	if port == "" {
		port = "9000"
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s
MTU = %d

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:%s
PersistentKeepalive = %d`,
		strings.TrimSpace(p.ClientPrivateKey),
		addr,
		dns,
		mtu,
		strings.TrimSpace(p.ServerPublicKey),
		port,
		DefaultKeepalive,
	)
}
