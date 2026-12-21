package convert

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// parseTsubasa accepts Yamabiko links.
// Avoid returning URL parser errors, which can include the password.
func parseTsubasa(line string, names map[string]int) (map[string]any, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("tsubasa: invalid server URL")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("tsubasa: expected port 1-65535")
	}
	password := u.User.Username()
	if suffix, ok := u.User.Password(); ok {
		password += ":" + suffix
	}
	if password == "" {
		return nil, errors.New("tsubasa: missing password")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("tsubasa: malformed query")
	}
	for key, values := range q {
		switch key {
		case "transport", "obfs", "look", "sni":
		case "via":
			if q.Get(key) != "" {
				return nil, errors.New("tsubasa: relay chains are unsupported")
			}
		default:
			return nil, errors.New("tsubasa: unknown URL option")
		}
		if len(values) != 1 {
			return nil, errors.New("tsubasa: duplicate URL option")
		}
	}
	carrier := strings.ToLower(q.Get("transport"))
	switch carrier {
	case "":
		carrier = "udp"
	case "udp", "tcp":
	default:
		return nil, errors.New("tsubasa: unsupported URL transport")
	}
	node := map[string]any{"type": "tsubasa", "server": u.Hostname(), "port": int(port), "password": password, "udp": true, "obfs": false}
	switch strings.ToLower(q.Get("obfs")) {
	case "", "none":
	case "tls":
		if carrier != "udp" {
			return nil, errors.New("tsubasa: Obfs requires UDP")
		}
		node["obfs"], node["obfs-prefix"] = true, "tls"
	default:
		return nil, errors.New("tsubasa: invalid obfs prefix")
	}
	sni := q.Get("sni")
	if look := strings.ToLower(q.Get("look")); look != "" {
		if sni == "" || node["obfs"] == true || !(look == "quic" && carrier == "udp" || look == "tls" && carrier == "tcp") {
			return nil, errors.New("tsubasa: incompatible Look, transport, SNI or Obfs")
		}
		node["look"], node["look-name"] = look, sni
	} else if carrier == "tcp" && sni != "" {
		carrier = "tls"
		node["sni"] = sni
	}
	name := u.Fragment
	if name == "" {
		name = u.Host
	}
	node["name"] = uniqueName(names, name)
	node["transport"] = carrier
	return node, nil
}
