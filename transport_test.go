package caddywireguard

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
)

func TestTransportUnmarshalCaddyfile(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
	wireguard {
		tunnel home
		dial_timeout 5s
		tls_insecure_skip_verify
		tls_server_name internal.example.com
	}
	`)
	var tr Transport
	if err := tr.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}
	if tr.TunnelName != "home" {
		t.Fatalf("TunnelName = %q, want home", tr.TunnelName)
	}
	if time.Duration(tr.DialTimeout) != 5*time.Second {
		t.Fatalf("DialTimeout = %v, want 5s", time.Duration(tr.DialTimeout))
	}
	if tr.TLS == nil {
		t.Fatal("TLS = nil, want non-nil after tls_* options")
	}
	if !tr.TLS.InsecureSkipVerify {
		t.Fatal("TLS.InsecureSkipVerify = false, want true")
	}
	if tr.TLS.ServerName != "internal.example.com" {
		t.Fatalf("TLS.ServerName = %q", tr.TLS.ServerName)
	}
}

func TestTransportUnmarshalCaddyfileWithoutTLSOptions(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
	wireguard {
		tunnel home
	}
	`)
	var tr Transport
	if err := tr.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}
	if tr.TLS != nil {
		t.Fatalf("TLS = %+v, want nil when no tls_* option is used", tr.TLS)
	}
	if tr.DialTimeout != 0 {
		t.Fatalf("DialTimeout = %v, want 0 (unset)", tr.DialTimeout)
	}
}

func TestTransportUnmarshalCaddyfileErrors(t *testing.T) {
	for name, input := range map[string]string{
		"unknown option":  "wireguard {\n\tbogus\n}",
		"tunnel no arg":   "wireguard {\n\ttunnel\n}",
		"tunnel two args": "wireguard {\n\ttunnel a b\n}",
		"bad duration":    "wireguard {\n\ttunnel a\n\tdial_timeout nope\n}",
	} {
		var tr Transport
		if err := tr.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
			t.Errorf("UnmarshalCaddyfile(%s) error = nil, want error", name)
		}
	}
}

func TestTransportEffectiveDialTimeout(t *testing.T) {
	cases := []struct {
		configured caddy.Duration
		want       time.Duration
	}{
		{0, defaultDialTimeout},                            // unset: default applies
		{caddy.Duration(-1 * time.Second), 0},              // negative: disabled
		{caddy.Duration(5 * time.Second), 5 * time.Second}, // explicit value
	}
	for _, tc := range cases {
		tr := &Transport{DialTimeout: tc.configured}
		if got := tr.effectiveDialTimeout(); got != tc.want {
			t.Errorf("effectiveDialTimeout(%v) = %v, want %v", time.Duration(tc.configured), got, tc.want)
		}
	}
}

func TestTransportProvisionRequiresTunnelName(t *testing.T) {
	tr := new(Transport)
	err := tr.Provision(testCaddyContext(t))
	if err == nil {
		t.Fatal("Provision() error = nil, want missing tunnel name error")
	}
	if !strings.Contains(err.Error(), "tunnel name is required") {
		t.Fatalf("Provision() error = %v", err)
	}
}

// TestTransportProvisionAppNotConfigured asserts the precise AC4 error when
// no wireguard app exists in the config (AppIfConfigured/ErrNotConfigured).
func TestTransportProvisionAppNotConfigured(t *testing.T) {
	tr := &Transport{TunnelName: "home"}
	err := tr.Provision(testCaddyContext(t))
	if err == nil {
		t.Fatal("Provision() error = nil, want app-not-configured error")
	}
	if !strings.Contains(err.Error(), "wireguard app is not configured") {
		t.Fatalf("Provision() error = %v, want app-not-configured message", err)
	}
}

// TestTransportProvisionWithApp provisions transports against a real running
// config, covering both the success path and the unknown-tunnel-name error
// (AC4) through the actual App instance.
func TestTransportProvisionWithApp(t *testing.T) {
	cfgJSON := fmt.Sprintf(`{
		"admin": {"disabled": true, "config": {"persist": false}},
		"apps": {
			"wireguard": {
				"tunnels": {
					"home": {
						"private_key": %q,
						"peer_public_key": %q,
						"endpoint": "127.0.0.1:51820",
						"addresses": ["10.7.0.2/32"],
						"log_level": "silent"
					}
				}
			}
		}
	}`, testKey(t), testKey(t))
	if err := caddy.Load([]byte(cfgJSON), true); err != nil {
		t.Fatalf("caddy.Load() error = %v", err)
	}
	defer func() {
		if err := caddy.Stop(); err != nil {
			t.Errorf("caddy.Stop() error = %v", err)
		}
	}()
	ctx := caddy.ActiveContext()

	tr := &Transport{TunnelName: "home"}
	if err := tr.Provision(ctx); err != nil {
		t.Fatalf("Provision(home) error = %v", err)
	}
	defer func() { _ = tr.Cleanup() }()
	if tr.transport == nil {
		t.Fatal("inner transport = nil after Provision")
	}

	unknown := &Transport{TunnelName: "nope"}
	err := unknown.Provision(ctx)
	if err == nil {
		t.Fatal("Provision(nope) error = nil, want unknown tunnel error")
	}
	if !strings.Contains(err.Error(), `unknown wireguard tunnel "nope"`) || !strings.Contains(err.Error(), "home") {
		t.Fatalf("Provision(nope) error = %v, want unknown-tunnel message listing defined tunnels", err)
	}

	// AC7: the dial timeout must actually bound dials through the tunnel.
	// The tunnel's peer endpoint has no listener, so a netstack dial never
	// completes (SYNs are silently retransmitted); without the timeout this
	// RoundTrip would hang until the request context — here unbounded — gave
	// up.
	timed := &Transport{TunnelName: "home", DialTimeout: caddy.Duration(250 * time.Millisecond)}
	if err := timed.Provision(ctx); err != nil {
		t.Fatalf("Provision(timed) error = %v", err)
	}
	defer func() { _ = timed.Cleanup() }()
	req, err := http.NewRequest(http.MethodGet, "http://10.7.0.1/", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	start := time.Now()
	if _, err := timed.RoundTrip(req); err == nil {
		t.Fatal("RoundTrip() through a dead tunnel error = nil, want dial timeout error")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("RoundTrip() through a dead tunnel returned after %v, want the 250ms dial_timeout to bound it", elapsed)
	}
}

func TestTransportSetScheme(t *testing.T) {
	cases := []struct {
		name string
		tls  *reverseproxy.TLSConfig
		url  *url.URL
		want string
	}{
		{"no TLS empty scheme", nil, &url.URL{Host: "upstream:8080"}, "http"},
		{"TLS empty scheme", &reverseproxy.TLSConfig{}, &url.URL{Host: "upstream:8080"}, "https"},
		{"TLS except port", &reverseproxy.TLSConfig{ExceptPorts: []string{"8080"}}, &url.URL{Host: "upstream:8080"}, "http"},
		{"existing scheme preserved", nil, &url.URL{Scheme: "https", Host: "upstream:8443"}, "https"},
	}
	for _, tc := range cases {
		tr := &Transport{TLS: tc.tls}
		req := &http.Request{URL: tc.url}
		tr.SetScheme(req)
		if req.URL.Scheme != tc.want {
			t.Errorf("%s: scheme = %q, want %q", tc.name, req.URL.Scheme, tc.want)
		}
	}
}

// TestTransportEnableTLSAdaptationSemantics asserts the two-phase TLS design:
// EnableTLS/TLSEnabled are called during Caddyfile adaptation (no caddy
// context, before Provision), so they must work on a bare value and only
// touch the serializable tls field.
func TestTransportEnableTLSAdaptationSemantics(t *testing.T) {
	tr := new(Transport)
	if tr.TLSEnabled() {
		t.Fatal("TLSEnabled() = true on fresh transport, want false")
	}
	base := new(reverseproxy.TLSConfig)
	if err := tr.EnableTLS(base); err != nil {
		t.Fatalf("EnableTLS() error = %v", err)
	}
	if !tr.TLSEnabled() {
		t.Fatal("TLSEnabled() = false after EnableTLS, want true")
	}
	if tr.TLS != base {
		t.Fatal("EnableTLS must store the provided base config in the tls field")
	}
}

func TestTransportOverrideHealthCheckScheme(t *testing.T) {
	cases := []struct {
		name string
		tls  *reverseproxy.TLSConfig
		port string
		want string
	}{
		{"no TLS", nil, "80", "http"},
		{"TLS enabled", &reverseproxy.TLSConfig{}, "443", "https"},
		{"TLS except port", &reverseproxy.TLSConfig{ExceptPorts: []string{"8080"}}, "8080", "http"},
	}
	for _, tc := range cases {
		tr := &Transport{TLS: tc.tls}
		base := &url.URL{Scheme: "http", Host: "upstream"}
		tr.OverrideHealthCheckScheme(base, tc.port)
		if base.Scheme != tc.want {
			t.Errorf("%s: scheme = %q, want %q", tc.name, base.Scheme, tc.want)
		}
	}
}

// TestTransportRoundTripSetsScheme sends a real request with an empty URL
// scheme (as the reverse_proxy handler does) through RoundTrip; without the
// SetScheme step the inner http.Transport would fail with "unsupported
// protocol scheme".
func TestTransportRoundTripSetsScheme(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q) error = %v", srv.URL, err)
	}

	tr := &Transport{transport: &http.Transport{}}
	defer func() { _ = tr.Cleanup() }()

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	req.URL.Scheme = "" // the reverse_proxy handler only sets req.URL.Host
	req.URL.Host = srvURL.Host

	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() error = %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading body: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
}

func TestTransportCleanupWithoutProvision(t *testing.T) {
	if err := new(Transport).Cleanup(); err != nil {
		t.Fatalf("Cleanup() on unprovisioned transport error = %v", err)
	}
}
