package route

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

type testStatusAdapter struct {
	*outbound.Base
	status func(context.Context) (any, error)
}

func (a *testStatusAdapter) Status(ctx context.Context) (any, error) {
	return a.status(ctx)
}

func TestProxyStatus(t *testing.T) {
	base := outbound.NewBase(outbound.BaseOption{Name: "tailnet test"})
	statusAdapter := &testStatusAdapter{
		Base: base,
		status: func(ctx context.Context) (any, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("status request has no timeout")
			}
			return map[string]any{
				"BackendState": "NeedsLogin",
				"AuthURL":      "https://login.example.test/authorize",
				"TailscaleIPs": []string{"100.64.0.1"},
			}, nil
		},
	}
	proxies := tunnel.Proxies()
	proxies[base.Name()] = adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(statusAdapter))
	ordinary := outbound.NewBase(outbound.BaseOption{Name: "ordinary"})
	proxies["ordinary"] = adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(ordinary))
	defer delete(proxies, base.Name())
	defer delete(proxies, "ordinary")

	router := proxyRouter()
	t.Run("status and escaped name", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/tailnet%20test/status", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
		}
		var body map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body["BackendState"] != "NeedsLogin" || body["AuthURL"] != "https://login.example.test/authorize" {
			t.Fatalf("unexpected status: %v", body)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/ordinary/status", nil))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", recorder.Code)
		}
	})
	t.Run("missing", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/missing/status", nil))
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", recorder.Code)
		}
	})
	t.Run("backend error", func(t *testing.T) {
		statusAdapter.status = func(context.Context) (any, error) {
			return nil, errors.New("backend unavailable")
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/tailnet%20test/status", nil))
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", recorder.Code)
		}
	})
	t.Run("request deadline", func(t *testing.T) {
		statusAdapter.status = func(ctx context.Context) (any, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/tailnet%20test/status", nil).WithContext(ctx)
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusGatewayTimeout {
			t.Fatalf("status = %d, want 504", recorder.Code)
		}
	})
}

var _ C.ProxyStatusProvider = (*testStatusAdapter)(nil)
