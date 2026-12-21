package look

import (
	"bytes"
	"crypto/mlkem"

	tls "github.com/metacubex/utls"
	"golang.org/x/crypto/cryptobyte"
)

func (c *client) hello(name string, udp bool) ([]byte, error) {
	spec, err := tls.UTLSIdToSpec(tls.HelloChrome_133)
	if err != nil {
		return nil, err
	}
	ech, err := c.ech()
	if err != nil {
		return nil, err
	}
	for i, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *tls.KeyShareExtension:
			for j, share := range e.KeyShares {
				switch share.Group {
				case 0x11ec:
					e.KeyShares[j].Data = bytes.Join([][]byte{c.ek, c.public}, nil)
				case tls.X25519:
					e.KeyShares[j].Data = c.public
				}
			}
		case *tls.GREASEEncryptedClientHelloExtension:
			spec.Extensions[i] = &tls.GenericExtension{Id: 0xfe0d, Data: ech}
		case *tls.ALPNExtension:
			if udp {
				e.AlpnProtocols = []string{"h3"}
			}
		case *tls.ApplicationSettingsExtensionNew:
			if udp {
				e.SupportedProtocols = []string{"h3"}
			}
		case *tls.SupportedVersionsExtension:
			if udp {
				e.Versions = []uint16{tls.VersionTLS13}
			}
		}
	}
	if udp {
		spec.CipherSuites = spec.CipherSuites[1:4]
		// QUIC transport parameters include an empty initial source connection ID.
		params := []byte{1, 4, 0x80, 0, 0x75, 0x30, 3, 2, 0x45, 0xac, 4, 4, 0x80, 0xf0, 0, 0,
			5, 4, 0x80, 0x60, 0, 0, 6, 4, 0x80, 0x60, 0, 0, 7, 4, 0x80, 0x60, 0, 0,
			8, 2, 0x40, 100, 9, 2, 0x40, 100, 12, 0, 14, 1, 4, 15, 0}
		spec.Extensions = append(spec.Extensions, &tls.GenericExtension{Id: 57, Data: params})
	}
	u := tls.UClient(c.Conn, &tls.Config{ServerName: name}, tls.HelloCustom)
	if err = u.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	h := u.HandshakeState.Hello
	if udp {
		h.SessionId = nil
	}
	if err = u.MarshalClientHello(); err != nil {
		return nil, err
	}
	c.sessionID = h.SessionId
	return h.Raw, nil
}

type serverHello struct {
	suite      uint16
	public, ct []byte
}

func parseHello(packet, sid []byte) *serverHello {
	s := cryptobyte.String(packet)
	var typ, compression byte
	var version, suite uint16
	var msg, echo, exts cryptobyte.String
	if !s.ReadUint8(&typ) || typ != 2 || !s.ReadUint24LengthPrefixed(&msg) || !s.Empty() ||
		!msg.ReadUint16(&version) || version != 0x303 || !msg.Skip(32) ||
		!msg.ReadUint8LengthPrefixed(&echo) || !bytes.Equal(echo, sid) ||
		!msg.ReadUint16(&suite) || suite < 0x1301 || suite > 0x1303 ||
		!msg.ReadUint8(&compression) || compression != 0 || !msg.ReadUint16LengthPrefixed(&exts) || !msg.Empty() {
		return nil
	}
	var selected bool
	var share cryptobyte.String
	for !exts.Empty() {
		var kind uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&kind) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil
		}
		switch kind {
		case 43:
			if selected || !bytes.Equal(data, []byte{3, 4}) {
				return nil
			}
			selected = true
		case 51:
			var group uint16
			if share != nil || !data.ReadUint16(&group) || group != 0x11ec ||
				!data.ReadUint16LengthPrefixed(&share) || !data.Empty() ||
				len(share) != mlkem.CiphertextSize768+32 {
				return nil
			}
		default:
			return nil
		}
	}
	if !selected || share == nil {
		return nil
	}
	return &serverHello{suite: suite, ct: share[:mlkem.CiphertextSize768], public: share[mlkem.CiphertextSize768:]}
}

func (sh *serverHello) finishedSize() int {
	if sh.suite == 0x1302 {
		return 69
	}
	return 53
}
