package caddywireguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
)

func init() {
	caddy.RegisterModule(&Transport{})
}

// defaultDialTimeout bounds upstream dials when dial_timeout is unset. A
// netstack dial has no fast-failure path (SYNs are silently retransmitted
// while the tunnel is down), so without a bound every request would hang for
// as long as its own context allows — which for reverse_proxy is unbounded by
// default.
const defaultDialTimeout = 10 * time.Second

// Transport is a reverse_proxy transport (`http.reverse_proxy.transport.wireguard`)
// that dials upstreams through a named userspace WireGuard tunnel defined in
// the global `wireguard` app. The tunnel is owned by the app and shared with
// every other referrer of the same name; this module only borrows it.
type Transport struct {
	// TunnelName is the name of the tunnel in the wireguard app to dial
	// through. Required.
	TunnelName string `json:"tunnel,omitempty"`

	// TLS governs TLS to the upstream (inside the tunnel). If nil, TLS is
	// disabled. Note that server_name only supports a static value:
	// placeholders are not supported.
	TLS *reverseproxy.TLSConfig `json:"tls,omitempty"`

	// DialTimeout bounds each upstream dial through the tunnel. Zero (unset)
	// applies the 10s default; a negative value disables the timeout
	// entirely, leaving dials bounded only by the request context.
	DialTimeout caddy.Duration `json:"dial_timeout,omitempty"`

	transport *http.Transport
}

// CaddyModule returns the Caddy module information.
func (*Transport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.reverse_proxy.transport.wireguard",
		New: func() caddy.Module { return new(Transport) },
	}
}

// Provision resolves the named tunnel from the wireguard app and assembles
// the underlying HTTP transport.
func (t *Transport) Provision(ctx caddy.Context) error {
	if t.TunnelName == "" {
		return fmt.Errorf("a tunnel name is required")
	}

	appIface, err := ctx.AppIfConfigured("wireguard")
	if err != nil {
		if errors.Is(err, caddy.ErrNotConfigured) {
			return fmt.Errorf("the wireguard app is not configured; add a global wireguard block defining tunnel %q", t.TunnelName)
		}
		return err
	}
	tunnel, err := appIface.(*App).Tunnel(t.TunnelName)
	if err != nil {
		return err
	}

	var tlsConfig *tls.Config
	if t.TLS != nil {
		tlsConfig, err = t.TLS.MakeTLSClientConfig(ctx)
		if err != nil {
			return fmt.Errorf("making TLS client config: %v", err)
		}
		// tlsConfig may be nil here (all-default TLS settings); a nil
		// TLSClientConfig on http.Transport is valid and means stdlib
		// defaults, so nothing more to do.
	}

	timeout := t.effectiveDialTimeout()
	t.transport = &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				// The netstack dial only watches ctx until the connect
				// completes; canceling afterwards does not affect the
				// established conn.
				defer cancel()
			}
			return tunnel.DialContext(ctx, network, address)
		},
		TLSClientConfig: tlsConfig,
	}
	return nil
}

// effectiveDialTimeout resolves the configured DialTimeout: zero (unset)
// means the default, negative disables the timeout (returned as 0).
func (t *Transport) effectiveDialTimeout() time.Duration {
	timeout := time.Duration(t.DialTimeout)
	switch {
	case timeout == 0:
		return defaultDialTimeout
	case timeout < 0:
		return 0
	default:
		return timeout
	}
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.SetScheme(req)
	return t.transport.RoundTrip(req)
}

// SetScheme ensures that the outbound request has a scheme in its URL: the
// reverse_proxy handler only sets req.URL.Host, and the underlying
// http.Transport requires a scheme. This mirrors the built-in HTTP
// transport's semantics, including the tls except_ports carve-out.
func (t *Transport) SetScheme(req *http.Request) {
	if req.URL.Scheme != "" {
		return
	}
	if t.tlsForPort(req.URL.Port()) {
		req.URL.Scheme = "https"
	} else {
		req.URL.Scheme = "http"
	}
}

// tlsForPort reports whether TLS should be used to an upstream on the given
// port, honoring tls except_ports like the built-in HTTP transport.
func (t *Transport) tlsForPort(port string) bool {
	return t.TLS != nil && !slices.Contains(t.TLS.ExceptPorts, port)
}

// TLSEnabled returns true if TLS is enabled. Like EnableTLS, it is called
// during Caddyfile adaptation (before Provision), so it must only depend on
// configuration fields.
func (t *Transport) TLSEnabled() bool {
	return t.TLS != nil
}

// EnableTLS enables TLS on the transport. It is called during Caddyfile
// adaptation for https upstreams, after which the transport is re-serialized
// to JSON — so it must only set the serializable tls field and do no
// provisioning work.
func (t *Transport) EnableTLS(base *reverseproxy.TLSConfig) error {
	t.TLS = base
	return nil
}

// OverrideHealthCheckScheme upgrades active health check probes to https when
// TLS is enabled; without it the health checker would probe https upstreams
// with its hardcoded default http scheme, in cleartext.
func (t *Transport) OverrideHealthCheckScheme(base *url.URL, port string) {
	if t.tlsForPort(port) {
		base.Scheme = "https"
	}
}

// Cleanup closes idle connections. It deliberately does NOT close the tunnel:
// the wireguard app owns it and other modules may share it.
func (t *Transport) Cleanup() error {
	if t.transport != nil {
		t.transport.CloseIdleConnections()
	}
	return nil
}

// UnmarshalCaddyfile parses the transport block:
//
//	transport wireguard {
//	    tunnel <name>
//	    dial_timeout <duration>
//	    tls_insecure_skip_verify
//	    tls_server_name <name>
//	}
func (t *Transport) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume transport name
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "tunnel":
			if !d.NextArg() {
				return d.ArgErr()
			}
			t.TunnelName = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "dial_timeout":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("parsing dial_timeout: %v", err)
			}
			t.DialTimeout = caddy.Duration(dur)
			if d.NextArg() {
				return d.ArgErr()
			}
		case "tls_insecure_skip_verify":
			if d.NextArg() {
				return d.ArgErr()
			}
			if t.TLS == nil {
				t.TLS = new(reverseproxy.TLSConfig)
			}
			t.TLS.InsecureSkipVerify = true
		case "tls_server_name":
			if !d.NextArg() {
				return d.ArgErr()
			}
			if t.TLS == nil {
				t.TLS = new(reverseproxy.TLSConfig)
			}
			t.TLS.ServerName = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		default:
			return d.Errf("unrecognized wireguard transport option %q", d.Val())
		}
	}
	return nil
}

// Interface guards
var (
	_ caddy.Module                                     = (*Transport)(nil)
	_ caddy.Provisioner                                = (*Transport)(nil)
	_ caddy.CleanerUpper                               = (*Transport)(nil)
	_ http.RoundTripper                                = (*Transport)(nil)
	_ reverseproxy.TLSTransport                        = (*Transport)(nil)
	_ reverseproxy.HealthCheckSchemeOverriderTransport = (*Transport)(nil)
	_ caddyfile.Unmarshaler                            = (*Transport)(nil)
)
