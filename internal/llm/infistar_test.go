package llm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureInfistarKey = "sk-fixture-infistar-not-a-credential"
const fixtureInfistarCompletion = `{"choices":[{"message":{"role":"assistant","content":"  answered  \n"},"finish_reason":"stop"}]}`

func startInfistarFixture(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"infistar.ai", "infistar.cc"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, roots
}

func attachInfistarFixture(t *testing.T, c *Client, srv *httptest.Server, roots *x509.CertPool) {
	t.Helper()
	transport := c.httpClient.Transport.(*http.Transport)
	transport.TLSClientConfig.RootCAs = roots
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "infistar.ai:443" && address != "infistar.cc:443" {
			t.Errorf("unexpected dial target: %s", address)
			return nil, errors.New("unexpected dial target")
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
}

func newInfistarFixtureClient(t *testing.T, timeout time.Duration, options InfistarOptions, handler http.HandlerFunc) *Client {
	t.Helper()
	srv, roots := startInfistarFixture(t, handler)
	c, err := NewInfistarClient("", fixtureInfistarKey, "route/primary", timeout, options)
	if err != nil {
		t.Fatal(err)
	}
	attachInfistarFixture(t, c, srv, roots)
	return c
}

func verifyInfistarChatRequest(t *testing.T, r *http.Request, accept string) {
	t.Helper()
	if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" || r.URL.RawQuery != "" ||
		r.Header.Get("Authorization") != "Bearer "+fixtureInfistarKey ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != accept {
		t.Errorf("unexpected chat request: %s %s (accept: %s)", r.Method, r.URL, r.Header.Get("Accept"))
	}
}

func TestInfistarChatWireOptionsAndConnectionPool(t *testing.T) {
	sse := "data: {\"choices\":[{\"delta\":{\"content\":\"  answered  \\n\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	var mu sync.Mutex
	var bodies []map[string]any
	var clients []string
	c := newInfistarFixtureClient(t, time.Second, InfistarOptions{Stream: true, MaxTokens: 17, ReasoningEffort: " low "}, func(w http.ResponseWriter, r *http.Request) {
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		bodies = append(bodies, request)
		clients = append(clients, r.RemoteAddr)
		mu.Unlock()
		if request["stream"] == true {
			verifyInfistarChatRequest(t, r, "text/event-stream")
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			_, _ = io.WriteString(w, sse)
			return
		}
		verifyInfistarChatRequest(t, r, "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"  {\"answer\":\"ok\"}\n"},"finish_reason":"stop"}]}`)
	})
	messages := []Message{{Role: "system", Content: " review prefix "}, {Role: "user", Content: " Analyze. "}}
	tools := []ToolDefinition{{Type: "function", Function: FunctionDefinition{Name: "read", Description: "Read a fixture", Parameters: map[string]string{"type": "object"}}}}
	alternate := c.WithModel("route/Alternate")
	for i, client := range []*Client{c, alternate, alternate.WithModel(c.Model())} {
		var result ChatResponse
		var err error
		wantContent := "  answered  \n"
		if i == 1 {
			wantContent = "  {\"answer\":\"ok\"}\n"
			result, err = client.ChatWithOptions(context.Background(), messages, tools, ChatOptions{JSONMode: true, DisableThinking: true})
		} else {
			result, err = client.Chat(context.Background(), messages, tools)
		}
		if err != nil || result.Message.Content != wantContent || result.UsageReported || result.Duration <= 0 || (result.TimeToFirstToken > 0) != (i != 1) {
			t.Fatalf("call %d: unexpected response %+v, err=%v", i, result, err)
		}
	}
	var primary, override map[string]any
	_ = json.Unmarshal([]byte(`{"model":"route/primary","messages":[{"role":"system","content":" review prefix "},{"role":"user","content":" Analyze. "}],"tools":[{"type":"function","function":{"name":"read","description":"Read a fixture","parameters":{"type":"object"}}}],"stream":true,"max_tokens":17,"reasoning_effort":"low"}`), &primary)
	_ = json.Unmarshal([]byte(`{"model":"route/Alternate","messages":[{"role":"system","content":" review prefix "},{"role":"user","content":" Analyze. "}],"tools":[{"type":"function","function":{"name":"read","description":"Read a fixture","parameters":{"type":"object"}}}],"response_format":{"type":"json_object"},"thinking":{"type":"disabled"}}`), &override)
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(bodies, []map[string]any{primary, override, primary}) {
		t.Fatalf("unexpected request bodies: %#v", bodies)
	}
	if len(clients) != 3 || clients[0] != clients[1] || clients[1] != clients[2] {
		t.Fatalf("chat calls did not share a connection: %v", clients)
	}
	stats := alternate.InfistarStats()
	if stats.LatencySamples != 3 || stats.UnknownUsageResponses != 3 || stats.TTFTSamples != 2 || stats.CacheMissResponses != 0 {
		t.Fatalf("unexpected cross-model stats: %+v", stats)
	}
}

func TestInfistarOfficialURLsOnly(t *testing.T) {
	for _, valid := range []string{"", InfistarURL, InfistarChinaURL} {
		c, err := NewInfistarClient(valid, fixtureInfistarKey, "", time.Second, InfistarOptions{})
		want := valid
		if want == "" {
			want = InfistarURL
		}
		if err != nil || c.baseURL != want || c.Model() != "" {
			t.Fatalf("expected catalog client for %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{"http://infistar.ai/v1", "https://infistar.ai/v1/", "https://INFISTAR.ai/v1", " https://infistar.ai/v1",
		"https://infistar.ai:443/v1", "https://infistar.ai/v1?key=" + fixtureInfistarKey, "https://infistar.ai/v1#", "https://infistar.ai/%76%31",
		"https://infistar.ai.evil.example/v1", "https://infistar.ai@evil.example/v1", "https://evil.example@infistar.ai/v1", "https://infistar.cc/v1/../v1"} {
		if err := ValidateInfistarURL(invalid); err == nil || strings.Contains(err.Error(), fixtureInfistarKey) {
			t.Fatalf("unsafe URL accepted or echoed: %v", err)
		}
	}
}

func TestInfistarRejectsUnsafeModelOverrides(t *testing.T) {
	var attempts atomic.Int32
	client := newInfistarFixtureClient(t, time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		_, _ = io.WriteString(w, fixtureInfistarCompletion)
	})
	for _, model := range []string{" ", "route\nfake", "route\x1b[2J", "route\u202e", "route\xff", fixtureInfistarKey} {
		if _, err := NewInfistarClient("", fixtureInfistarKey, model, time.Second, InfistarOptions{}); err == nil || strings.Contains(err.Error(), fixtureInfistarKey) {
			t.Fatal("unsafe model accepted or echoed by constructor")
		}
		override := client.WithModel(model)
		if _, err := override.Chat(context.Background(), nil, nil); err == nil || override.Model() != "" {
			t.Fatal("unsafe model override was accepted")
		}
	}
	if attempts.Load() != 0 {
		t.Fatal("an invalid override triggered a billable request")
	}
}

func TestInfistarVerifiesTLSAndRejectsRedirectsAndProxy(t *testing.T) {
	var requests atomic.Int32
	var proxyRequests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxyRequests.Add(1) }))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	srv, roots := startInfistarFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host != "infistar.cc" || r.TLS.ServerName != "infistar.cc" {
			t.Errorf("unexpected TLS identity: host=%q server_name=%q", r.Host, r.TLS.ServerName)
		}
		verifyInfistarChatRequest(t, r, "application/json")
		w.Header().Set("Location", "/v1/redirected?key="+fixtureInfistarKey)
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, fixtureInfistarKey)
	})
	c, err := NewInfistarClient(InfistarChinaURL, fixtureInfistarKey, "route/primary", time.Second, InfistarOptions{})
	if err != nil {
		t.Fatal(err)
	}
	attachInfistarFixture(t, c, srv, x509.NewCertPool())
	_, err = c.Chat(context.Background(), nil, nil)
	if !errors.Is(err, errInfistarTransport) || requests.Load() != 0 {
		t.Fatalf("untrusted TLS accepted: %v", err)
	}
	transport := c.httpClient.Transport.(*http.Transport)
	trusted := transport.Clone()
	trusted.TLSClientConfig.RootCAs = roots
	c.httpClient.Transport = trusted
	t.Cleanup(trusted.CloseIdleConnections)
	_, err = c.Chat(context.Background(), nil, nil)
	var status *InfistarHTTPError
	if !errors.As(err, &status) || status.StatusCode != http.StatusTemporaryRedirect || strings.Contains(err.Error(), fixtureInfistarKey) || requests.Load() != 1 || proxyRequests.Load() != 0 {
		t.Fatalf("redirect or proxy boundary failed: err=%v upstream=%d proxy=%d", err, requests.Load(), proxyRequests.Load())
	}
}

func TestInfistarRedactsFailuresAndNeverReplaysAmbiguousRequests(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
	}{
		{"invalid key", 401, fixtureInfistarKey},
		{"insufficient funds", 402, fixtureInfistarKey},
		{"permission", 403, fixtureInfistarKey},
		{"not found", 404, fixtureInfistarKey},
		{"upstream server error", 503, fixtureInfistarKey},
		{"upstream timeout", 504, fixtureInfistarKey},
		{"disconnected before response", 0, ""},
		{"truncated success", 200, `{"choices":[{"message":{"role":"assistant","content":"` + fixtureInfistarKey},
		{"embedded error", 200, `{"error":{"message":"` + fixtureInfistarKey + `"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			c := newInfistarFixtureClient(t, time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tc.code == 0 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return
				}
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			})
			_, err := c.Chat(context.Background(), nil, nil)
			var network net.Error
			if err == nil || strings.Contains(err.Error(), fixtureInfistarKey) || errors.Is(err, ErrTransient) ||
				errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &network) || requests.Load() != 1 {
				t.Fatalf("unsafe native error or replay: err=%v requests=%d", err, requests.Load())
			}
			if tc.code >= 300 {
				var status *InfistarHTTPError
				if !errors.As(err, &status) || status.StatusCode != tc.code {
					t.Fatalf("wrong HTTP classification: %v", err)
				}
			}
		})
	}
}

func TestInfistarRetriesOnlyExplicitRateLimit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		retryAfter string
		wantCalls  int32
		maxRetries int
	}{
		{"explicit zero", "0", 2, 1},
		{"jitter fallback", "invalid", 2, 1},
		{"long delay", "678", 1, 2},
		{"overflowing delay", "9999999999999999999999999999999", 1, 2},
		{"retries disabled", "0", 1, 0},
		{"exhausted", "0", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			c := newInfistarFixtureClient(t, time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 || tc.name == "exhausted" {
					w.Header().Set("Retry-After", tc.retryAfter)
					w.Header().Set("X-RateLimit-Remaining-Concurrent-Requests", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = io.WriteString(w, fixtureInfistarKey)
					return
				}
				_, _ = io.WriteString(w, fixtureInfistarCompletion)
			}).WithRetry(tc.maxRetries, time.Nanosecond)
			_, err := c.Chat(context.Background(), nil, nil)
			if tc.wantCalls == 2 && tc.name != "exhausted" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var status *InfistarHTTPError
				if !errors.As(err, &status) || status.StatusCode != http.StatusTooManyRequests || errors.Is(err, ErrTransient) || strings.Contains(err.Error(), fixtureInfistarKey) {
					t.Fatalf("unexpected 429 error: %v", err)
				}
			}
			stats := c.InfistarStats()
			if attempts.Load() != tc.wantCalls || stats.LatestRateLimits.ConcurrentRequests.Remaining == nil || *stats.LatestRateLimits.ConcurrentRequests.Remaining != 0 {
				t.Fatalf("unexpected attempts/rate limit: requests=%d stats=%+v", attempts.Load(), stats)
			}
		})
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if delay, ok := infistarRetryAfter(now.Add(7*time.Second).Format(http.TimeFormat), now); !ok || delay != 7*time.Second {
		t.Fatalf("Retry-After date interpreted as %v (%t)", delay, ok)
	}
}

func TestInfistarRequestDeadlineAndCallerCancellation(t *testing.T) {
	t.Run("request deadline is not a worker retry", func(t *testing.T) {
		var attempts atomic.Int32
		c := newInfistarFixtureClient(t, 150*time.Millisecond, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		})
		_, err := c.Chat(context.Background(), nil, nil)
		var network net.Error
		if !errors.Is(err, errInfistarTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) || attempts.Load() != 1 {
			t.Fatalf("unexpected timeout/replay: %v, attempts=%d", err, attempts.Load())
		}
	})
	t.Run("cancels an open stream", func(t *testing.T) {
		entered := make(chan struct{})
		c := newInfistarFixtureClient(t, time.Second, InfistarOptions{Stream: true}, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"listening\"}}]}\n\n")
			w.(http.Flusher).Flush()
			close(entered)
			<-r.Context().Done()
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := c.Chat(ctx, nil, nil)
			done <- err
		}()
		awaitInfistarSignal(t, entered)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected caller cancellation, got %v", err)
		}
	})
}

func awaitInfistarSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatal("fixture did not reach the expected state")
	}
}
