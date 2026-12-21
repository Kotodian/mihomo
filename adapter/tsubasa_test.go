package adapter

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestParseTsubasa(t *testing.T) {
	mapping := map[string]any{
		"type": "tsubasa", "name": "test", "server": "2001:db8::1", "port": 15300,
		"password": "test-password", "transport": "tcp",
		"dialer-proxy": "front", "interface-name": "test0", "routing-mark": 255,
	}
	for _, udp := range []bool{true, false} {
		mapping["udp"] = udp
		p, err := ParseProxy(mapping)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		info := p.ProxyInfo()
		if p.Type() != C.Tsubasa || p.Type().String() != "Tsubasa" || p.IsL3Protocol(nil) ||
			p.Addr() != "[2001:db8::1]:15300" || p.SupportUDP() != udp ||
			info.DialerProxy != "front" || info.Interface != "test0" || info.RoutingMark != 255 {
			t.Fatalf("unexpected proxy %s %s %+v", p.Type(), p.Addr(), info)
		}
	}
	for key, value := range map[string]any{
		"port": 65536, "transport": "bad", "password": "", "keepalive": -1,
	} {
		original := mapping[key]
		mapping[key] = value
		if p, err := ParseProxy(mapping); err == nil {
			_ = p.Close()
			t.Errorf("accepted invalid %s", key)
		}
		mapping[key] = original
	}
}
