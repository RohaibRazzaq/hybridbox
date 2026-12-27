package egress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"
)

type SecretURL []byte

func (s SecretURL) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *SecretURL) UnmarshalJSON(data []byte) error {
	var raw string
	if json.Unmarshal(data, &raw) != nil || len(raw) > 4096 {
		return errInvalidProxy
	}
	clear(*s)
	*s = []byte(raw)
	return nil
}
func (SecretURL) String() string   { return "[redacted]" }
func (SecretURL) GoString() string { return "[redacted]" }

type ProfileRequest struct {
	URL SecretURL `json:"url"`
}
type Profile struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	HostFingerprint string `json:"host_fingerprint"`
}

func (u *Upstream) Fingerprint() string {
	sum := sha256.Sum256([]byte(u.address))
	return hex.EncodeToString(sum[:8])
}
func (u *Upstream) InsecureAuth() bool { return u != nil && u.user != nil && u.kind != "https" }
func ManagedUpstream(raw []byte, allow bool) (*Upstream, error) {
	if len(raw) > 4096 {
		return nil, errInvalidProxy
	}
	u, err := ParseUpstream(string(raw))
	if err != nil || u == nil || u.InsecureAuth() && !allow {
		u.Clear()
		return nil, errInvalidProxy
	}
	_, port, _ := net.SplitHostPort(u.address)
	if !safeEndpoint(u.host, port) {
		u.Clear()
		return nil, errInvalidProxy
	}
	return u, nil
}
func safeEndpoint(host, port string) bool {
	switch port {
	case "22", "25", "53", "2375", "2376", "2379", "2380", "6443", "10250", "10255":
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return publicAddress(ip)
	}
	return strings.Contains(host, ".") && !localName(host)
}

// PinEndpoint checks every answer and protected alias, then returns a
// numeric address. TLS still authenticates the original host.
func PinEndpoint(ctx context.Context, addr string, protected []string) (string, error) {
	host, port, err := parsePolicyAuthority(addr, "", true)
	if err != nil || !safeEndpoint(host, port) {
		return "", errInvalidProxy
	}
	s := Server{cfg: Config{Resolver: net.DefaultResolver, DenyHosts: protected}, localAddresses: interfaceAddresses}
	ips, err := s.target(ctx, host)
	if err != nil || len(ips) == 0 {
		return "", errInvalidProxy
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}
func (d *Daemon) upstream(ctx context.Context, req CheckRequest, protected []string) (*Upstream, error) {
	var material ProfileRequest
	defer func() { clear(material.URL) }()
	if d.Control.Do(ctx, "POST", "/v1/egress/profiles/material"+d.proof, req, &material, "") != nil {
		return nil, errUnavailable
	}
	u, err := ManagedUpstream(material.URL, true)
	if err != nil {
		return nil, errUnavailable
	}
	pinned, err := PinEndpoint(ctx, u.address, protected)
	if err != nil || !slices.Contains(d.Endpoints, pinned) {
		u.Clear()
		return nil, errUnavailable
	}
	u.address = pinned
	return u, nil
}
