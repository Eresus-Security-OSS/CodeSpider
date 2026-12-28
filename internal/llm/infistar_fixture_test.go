package llm

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Route the test client only; production Infistar never accepts a loopback base URL.
func RouteInfistarFixture(t *testing.T, c *Client, fixture *httptest.Server) {
	t.Helper()
	transport := fixture.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "infistar.ai:443" {
			return nil, errors.New("unexpected fixture destination")
		}
		return (&net.Dialer{}).DialContext(ctx, network, fixture.Listener.Addr().String())
	}
	transport.TLSClientConfig.ServerName = fixture.Certificate().DNSNames[0]
	c.httpClient.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)
}
