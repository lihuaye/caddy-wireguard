// Package caddywireguard tunnels Caddy egress through userspace WireGuard.
//
// The tunnel is implemented entirely in userspace with wireguard-go and a
// gVisor netstack, so it needs no kernel module, TUN device, or root. Three
// modules are provided:
//
//   - wireguard: a global app defining named tunnels that the other two
//     modules reference by name and share (one device per key pair)
//   - http.reverse_proxy.transport.wireguard: a reverse_proxy transport that
//     dials upstreams through a named tunnel, e.g. to reach LAN services
//     behind a home broadband connection from a public Caddy
//   - caddy.listeners.anytls.outbounds.wireguard: an outbound for
//     caddy-anytls that routes authenticated proxy egress through the tunnel
//
// Build it into Caddy:
//
//	xcaddy build \
//	    --with github.com/lihuaye/caddy-wireguard
//
// See the README for configuration examples of all three modules.
package caddywireguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func init() {
	caddy.RegisterModule(&Outbound{})
}

// Outbound routes AnyTLS egress through a userspace WireGuard tunnel, either
// configured inline or referenced by name from the global wireguard app.
type Outbound struct {
	// TunnelConfig holds the inline tunnel parameters. It is embedded
	// anonymously so the JSON config surface stays flat (identical to before
	// the tunnel core was extracted into its own type). Mutually exclusive
	// with TunnelName.
	TunnelConfig

	// TunnelName references a named tunnel defined in the global wireguard
	// app instead of configuring one inline. When set, the outbound shares
	// the app-owned tunnel with every other referrer of that name (and never
	// closes it); combining it with any inline tunnel option is a
	// configuration error.
	TunnelName string `json:"tunnel,omitempty"`

	// mu guards tunnel and owned, which are set in Provision and cleared in
	// Cleanup while handler goroutines may still call
	// DialContext/ListenPacket during a config reload.
	mu     sync.RWMutex
	tunnel *Tunnel
	// owned records whether this outbound built the tunnel itself (inline
	// path) and therefore must close it in Cleanup; a tunnel borrowed from
	// the wireguard app is left alone.
	owned bool
}

// CaddyModule returns the Caddy module information.
func (*Outbound) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.listeners.anytls.outbounds.wireguard",
		New: func() caddy.Module { return new(Outbound) },
	}
}

// Provision brings up the userspace WireGuard interface (inline path) or,
// when a tunnel name is configured, borrows the shared tunnel from the global
// wireguard app.
func (o *Outbound) Provision(ctx caddy.Context) error {
	var tunnel *Tunnel
	var owned bool
	if o.TunnelName != "" {
		if !o.TunnelConfig.isZero() {
			return fmt.Errorf("tunnel %q cannot be combined with inline tunnel options", o.TunnelName)
		}
		var err error
		tunnel, err = resolveTunnel(ctx, o.TunnelName)
		if err != nil {
			return err
		}
	} else {
		var err error
		tunnel, err = o.TunnelConfig.buildTunnel(ctx, ctx.Logger(o))
		if err != nil {
			return err
		}
		owned = true
	}

	o.mu.Lock()
	o.tunnel = tunnel
	o.owned = owned
	o.mu.Unlock()
	return nil
}

// LookupNetIP resolves host through the tunnel so target DNS shares the tunnel
// egress path instead of using the Caddy host's resolver. See Tunnel.LookupNetIP
// for the network-family semantics.
func (o *Outbound) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	o.mu.RLock()
	tunnel := o.tunnel
	o.mu.RUnlock()
	if tunnel == nil {
		return nil, fmt.Errorf("wireguard outbound not provisioned")
	}
	return tunnel.LookupNetIP(ctx, network, host)
}

// DialContext opens a TCP connection through the tunnel.
func (o *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	o.mu.RLock()
	tunnel := o.tunnel
	o.mu.RUnlock()
	if tunnel == nil {
		return nil, fmt.Errorf("wireguard outbound not provisioned")
	}
	return tunnel.DialContext(ctx, network, address)
}

// ListenPacket opens a UDP socket on the tunnel for UDP-over-TCP relaying. See
// Tunnel.ListenPacket for the dual-stack dispatch behavior.
func (o *Outbound) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	o.mu.RLock()
	tunnel := o.tunnel
	o.mu.RUnlock()
	if tunnel == nil {
		return nil, fmt.Errorf("wireguard outbound not provisioned")
	}
	return tunnel.ListenPacket(ctx, network, address)
}

// Cleanup tears down the tunnel on config reload or shutdown. A tunnel
// borrowed from the wireguard app is not closed: the app owns it and other
// referrers may still be using it.
func (o *Outbound) Cleanup() error {
	o.mu.Lock()
	tunnel, owned := o.tunnel, o.owned
	o.tunnel, o.owned = nil, false
	o.mu.Unlock()
	if tunnel != nil && owned {
		return tunnel.Close() // closes the netstack; in-flight dials on it fail fast
	}
	return nil
}

// UnmarshalCaddyfile parses the wireguard outbound block.
func (o *Outbound) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume the outbound name
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		// Tunnel options are shared with the global wireguard app block;
		// outbound-specific options are handled below before erroring out.
		matched, err := o.TunnelConfig.unmarshalCaddyfileOption(d)
		if err != nil {
			return err
		}
		if matched {
			continue
		}
		switch d.Val() {
		case "tunnel":
			if !d.NextArg() {
				return d.ArgErr()
			}
			o.TunnelName = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		default:
			return d.Errf("unrecognized wireguard outbound option %q", d.Val())
		}
	}
	return nil
}

var (
	_ caddy.Module          = (*Outbound)(nil)
	_ caddy.Provisioner     = (*Outbound)(nil)
	_ caddy.CleanerUpper    = (*Outbound)(nil)
	_ caddyfile.Unmarshaler = (*Outbound)(nil)
)

// compile-time assertion that Outbound satisfies the anytls outbound contract
// (structurally identical to anytls.Outbound, kept local to avoid importing the
// main module and its dependency tree).
var _ interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
} = (*Outbound)(nil)
