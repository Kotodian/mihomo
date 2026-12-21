package provider

import (
	"encoding/base64"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestTsubasaSubscription(t *testing.T) {
	parse, err := NewProxiesParser("test", nil, "", "", "", "", overrideSchema{}, "")
	if err != nil {
		t.Fatal(err)
	}
	link := "tsubasa://example@localhost:15300#Local"
	mixed := strings.Join([]string{"tsubasa://invalid", link, "hysteria2://test@localhost:1234#Other", link}, "\n")
	for _, data := range []string{link, mixed, base64.StdEncoding.EncodeToString([]byte(mixed))} {
		proxies, err := parse([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range proxies {
			defer p.Close()
		}
		if len(proxies) == 0 || proxies[0].Type() != C.Tsubasa || proxies[0].Name() != "Local" {
			t.Fatal("missing Tsubasa node")
		}
		if data != link && (len(proxies) != 3 || proxies[2].Name() != "Local-01") {
			t.Fatal("mixed subscription lost a node")
		}
	}
	_, err = parse([]byte("tsubasa://private-value@localhost:65536"))
	if err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatal("invalid URL must produce a redacted error")
	}
}
