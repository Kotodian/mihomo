package convert_test

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/convert"
)

func TestTsubasaLinks(t *testing.T) {
	links := []string{
		"tsubasa://a%40b%3Ac@[2001:db8::1]:15300?obfs=tls#%E6%9D%B1%E4%BA%AC",
		"tsubasa://a:b+c@h:443?transport=tcp&sni=example.org#%E6%9D%B1%E4%BA%AC",
		"tsubasa://a%252F@h:123?transport=tcp&look=tls&sni=example.org",
		"tsubasa://example@h:15300?look=quic&sni=example.org",
		"tsubasa://example@h:15301?obfs=none",
	}
	nodes, err := convert.ConvertsV2Ray([]byte(strings.Join(links, "\r\n")))
	if err != nil || len(nodes) != len(links) {
		t.Fatalf("got %d nodes, %v", len(nodes), err)
	}
	expected := []map[string]any{
		{"password": "a@b:c", "name": "東京", "server": "2001:db8::1", "obfs": true, "obfs-prefix": "tls"},
		{"password": "a:b+c", "name": "東京-01", "transport": "tls", "sni": "example.org"},
		{"password": "a%2F", "name": "h:123", "transport": "tcp", "look": "tls", "look-name": "example.org"},
		{"transport": "udp", "look": "quic", "look-name": "example.org"},
		{"transport": "udp", "obfs": false},
	}
	for i, m := range nodes {
		for k, want := range expected[i] {
			if m[k] != want {
				t.Errorf("link %d: unexpected %s", i, k)
			}
		}
		p, err := adapter.ParseProxy(m)
		if err != nil {
			t.Fatal(err)
		}
		if !p.SupportUDP() || p.IsL3Protocol(nil) {
			t.Fatal("expected a native stream proxy with UDP")
		}
		p.Close()
	}
}

func TestTsubasaInvalidLink(t *testing.T) {
	for _, suffix := range []string{"", ":0", ":65536", ":x", ":443?obfs=%ZZ", ":53?look=quic", ":1?via=chain", ":443?transport=faketcp", ":1?obfs=none&obfs=tls", ":1?unknown=1", ":1?look=quic&obfs=tls&sni=example.org"} {
		_, err := convert.ConvertsV2Ray([]byte("tsubasa://private-value@h" + suffix))
		if err == nil || strings.Contains(err.Error(), "private-value") {
			t.Errorf("invalid or sensitive error for %q", suffix)
		}
	}
}
