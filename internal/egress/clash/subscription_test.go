package clash

import (
	"net/url"
	"strings"
	"testing"
)

func TestOnlyPinnedProxies(t *testing.T) {
	raw := []byte("mode: direct\nexternal-controller: 0.0.0.0:8080\nproxy-providers: {bad: {url: 'https://bad.example'}}\nrules: [DIRECT]\nproxies:\n  - {name: DIRECT, type: socks5, server: 8.8.8.8, port: 7891, dialer-proxy: DIRECT}\n")
	cfg, err := rewrite(t.Context(), raw, nil, 50123, "local-auth")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"DIRECT", "rules", "providers", "dialer-proxy", "bad.example", "0.0.0.0"} {
		if strings.Contains(string(cfg), field) {
			t.Error(field)
		}
	}
	for _, field := range []string{"127.0.0.1", "GLOBAL", "global", "hbx:local-auth", "8.8.8.8", "50123"} {
		if !strings.Contains(string(cfg), field) {
			t.Error(field)
		}
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "192.168.1.2"} {
		if _, err := rewrite(t.Context(), []byte(strings.ReplaceAll(string(raw), "8.8.8.8", host)), nil, 50123, "secret"); err == nil {
			t.Fatal(host)
		}
	}
	for _, link := range []string{"http://example.org", "https://example.org:444", "https://x:y@example.org"} {
		u, _ := url.Parse(link)
		if valid(u) {
			t.Fatal("invalid URL")
		}
	}
	if _, err := rewrite(t.Context(), make([]byte, maxBody+1), nil, 1, ""); err == nil {
		t.Fatal("oversize YAML")
	}
}
