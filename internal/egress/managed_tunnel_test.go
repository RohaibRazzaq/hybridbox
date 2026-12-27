//go:build !windows

package egress

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/authz"
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"github.com/SingularityX-Evolution/hybridbox/internal/transport"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
)

type delayedControl struct {
	pub        ed25519.PublicKey
	g          protocol.Grant
	registered chan string
}

func (c *delayedControl) Do(ctx context.Context, method, path string, body, out any, _ string) error {
	switch result := out.(type) {
	case *Directory:
		result.GrantPublicKey = base64.StdEncoding.EncodeToString(c.pub)
	case *protocol.NodeLease:
		result.InstanceID = body.(protocol.NodeLeaseRequest).InstanceID
		result.Epoch = 2
		result.ExpiresAt = time.Now().Add(time.Minute)
	case *NodeStatus:
		reg := body.(Registration)
		result.NodeID = reg.NodeID
		result.Role = reg.Role
		result.Status = protocol.EgressTunnelStatus{State: "connected", Mode: "relay", ProxyKind: "managed"}
		select {
		case c.registered <- reg.Address:
		default:
		}
	case *CheckResult:
		if body.(CheckRequest).GrantID != c.g.ID {
			return errUnavailable
		}
		time.Sleep(150 * time.Millisecond)
		result.Grant = c.g
		result.Sandbox = protocol.Sandbox{ID: "box", NodeID: "compute", Owner: "alice", Project: "poc", Generation: 1, Desired: "running", NetworkPolicy: &protocol.NetworkPolicy{EgressMode: "relay", EgressNodeID: "relay", EgressProfileID: "egp-demo", ProxyPublicWeb: true}}
	case *ProfileRequest:
		if !strings.HasPrefix(path, "/v1/egress/profiles/material?") || body.(CheckRequest).GrantID != c.g.ID {
			return errUnavailable
		}
		time.Sleep(300 * time.Millisecond)
		result.URL = SecretURL("http://8.8.8.8:8080")
	default:
		return errUnavailable
	}
	return ctx.Err()
}

func TestManagedDelayedAdmission(t *testing.T) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("/tmp", "hbx-relay-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	relay, err := transport.NewLocalRelay(ctx, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	source, err := transport.NewServer(ctx, transport.Config{NodeID: "compute", Region: relay.Region, KeyPath: filepath.Join(dir, "key"), GrantPublicKey: pub, Lookup: func(context.Context, string, string) (protocol.Sandbox, protocol.Service, error) {
		return protocol.Sandbox{}, protocol.Service{}, errUnavailable
	}, Authorize: func(context.Context, protocol.Grant) error { return errUnavailable }})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	now := time.Now().UTC()
	g := protocol.Grant{ID: "grant-test", Actor: "alice", Project: "poc", SourcePeerKey: source.PeerKey(), SourceNodeID: "compute", TargetNodeID: "relay", TargetSandboxID: "box", TargetGeneration: 1, TargetLeaseEpoch: 1, Action: "egress", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	signed, err := authz.Sign(key, g)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "destination.example:443" {
			t.Error("unexpected target")
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		io.Copy(conn, rw.Reader)
	}))
	defer proxy.Close()
	control := &delayedControl{pub: pub, g: g, registered: make(chan string, 1)}
	d := Daemon{Managed: true, Control: control, NodeID: "relay", KeyPath: filepath.Join(dir, "relay"), Region: relay.Region, Endpoints: []string{"8.8.8.8:8080"}, dialer: &localTestDialer{backend: proxy.Listener.Addr().String()}}
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	var address string
	select {
	case address = <-control.registered:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() { cancel(); <-done }()
	peer := source.Client(address)
	defer peer.Close()
	path := filepath.Join(dir, "guest.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	go ForwardCreator(ctx, ln, func(ctx context.Context) (net.Conn, error) { return peer.Connect(ctx, signed) })
	guest, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	guest.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(guest, "CONNECT destination.example:443 HTTP/1.1\r\nHost: destination.example:443\r\n\r\nhello")
	br := bufio.NewReader(guest)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v %v", err, resp)
	}
	buf := make([]byte, 5)
	if _, err = io.ReadFull(br, buf); err != nil || string(buf) != "hello" {
		t.Fatal("roundtrip", err)
	}
}
