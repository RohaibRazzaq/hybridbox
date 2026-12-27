package egress

import (
	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
	"io"
	"net"
	"testing"
	"time"
)

func TestManagedEndpointRestrictions(t *testing.T) {
	for _, host := range []string{"10.200.0.1", "127.0.0.1", "169.254.169.254", "172.16.2.1", "192.168.1.1", "100.64.1.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "2002::1", "2001::1", "metadata.azure.com", "localhost", "168.63.129.16"} {
		if _, err := ManagedUpstream([]byte("https://"+net.JoinHostPort(host, "443")), true); err == nil {
			t.Errorf("accepted %s", host)
		}
	}
	for _, port := range []string{"22", "25", "53", "2375", "2379", "6443", "10250", "0", "65536"} {
		if _, err := ManagedUpstream([]byte("socks5://8.8.8.8:"+port), true); err == nil {
			t.Errorf("accepted %s", port)
		}
	}
	for _, scheme := range []string{"http", "https", "socks5", "socks5h"} {
		raw := []byte(scheme + "://u:p@proxy.example:443")
		if _, err := ManagedUpstream(raw, true); err != nil {
			t.Fatal(err)
		}
		if _, err := ManagedUpstream(raw, false); (err == nil) != (scheme == "https") {
			t.Fatal("incorrect auth guard")
		}
	}
	for _, addr := range []string{"direct", "https://proxy.example:443/sub?token=value", "socks5://proxy.example:443#test"} {
		if _, err := ManagedUpstream([]byte(addr), true); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if _, err := PinEndpoint(t.Context(), "8.8.8.8:443", []string{"8.8.8.8"}); err == nil {
		t.Fatal("protected endpoint accepted")
	}
}

func TestMixedSOCKSConnectAndDenial(t *testing.T) {
	echo, _ := echoFixture(t)
	s, d := startFixtureProxy(t, echo.Addr().String(), nil)
	for _, cmd := range []byte{2, 3, 1} {
		c, err := net.DialTimeout("tcp", s.Addr(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		host := "public.example.com"
		data := append([]byte{5, 1, 0, 5, cmd, 0, 3, byte(len(host))}, host...)
		c.Write(append(data, 1, 187, 42))
		buf := make([]byte, 12)
		if _, err = io.ReadFull(c, buf); err != nil || buf[0] != 5 || buf[1] != 0 || buf[2] != 5 {
			t.Fatal(buf, err)
		}
		if cmd == 1 {
			if _, err = io.ReadFull(c, buf[:1]); err != nil || buf[0] != 42 || buf[3] != 0 || d.count() != 1 {
				t.Fatal(buf, err)
			}
		} else if buf[3] != 7 || d.count() != 0 {
			t.Fatal("non-CONNECT command permitted")
		}
		c.Close()
	}
}
func TestSOCKSForbiddenPortAudit(t *testing.T) {
	events := make(chan Event, 1)
	s, d := startFixtureProxy(t, "", func(c *Config) { c.Audit = func(e Event) { events <- e } })
	conn, err := net.DialTimeout("tcp", s.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	conn.Write([]byte{5, 1, 0, 5, 1, 0, 1, 8, 8, 8, 8, 0, 22})
	buf := make([]byte, 12)
	if _, err := io.ReadFull(conn, buf); err != nil || buf[3] != 2 || d.count() != 0 {
		t.Fatal(buf, err)
	}
	select {
	case e := <-events:
		if e.Port != "22" || e.Reason != "endpoint_denied" || e.Outcome != "denied" {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("no audit")
	}
}
func TestTunnelPolicyPublicWebOnly(t *testing.T) {
	for _, mode := range []protocol.EgressMode{protocol.EgressModeCreator, protocol.EgressModeRelay} {
		p := &protocol.NetworkPolicy{EgressMode: mode, EgressNodeID: "creator"}
		if mode == protocol.EgressModeRelay {
			p.EgressProfileID = "egp-test"
		}
		s := Server{cfg: Config{Policy: p}, localAddresses: interfaceAddresses}
		if _, err := s.targetPort(t.Context(), "8.8.8.8", "443"); err == nil {
			t.Fatal("implicit public access")
		}
		p.ProxyPublicWeb = true
		if _, err := s.targetPort(t.Context(), "8.8.8.8", "443"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.targetPort(t.Context(), "8.8.8.8", "22"); err == nil {
			t.Fatal("ssh allowed")
		}
		if _, err := s.targetPort(t.Context(), "127.0.0.1", "80"); err == nil {
			t.Fatal("loopback allowed")
		}
		if _, err := Start(t.Context(), Config{Policy: p}); err == nil {
			t.Fatal("host fallback")
		}
	}
}
