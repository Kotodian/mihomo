//go:build with_gvisor && !no_tailscale && !unix

package outbound

import (
	"context"
	"errors"
	"net"
	"strings"
)

type tailscaleLocalAPIServer struct{}

func resolveTailscaleLocalAPISocket(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return "", errors.New("tailscale local-api-socket is not supported on this platform")
}

func startTailscaleLocalAPI(
	_ context.Context,
	_, _ string,
	_ func(context.Context, string, string) (net.Conn, error),
) (*tailscaleLocalAPIServer, error) {
	return nil, errors.New("tailscale local-api-socket is not supported on this platform")
}

func (s *tailscaleLocalAPIServer) Close() error {
	return nil
}
