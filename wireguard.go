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
//     caddy-anytls (v0.5.1 or later) that routes authenticated proxy egress
//     through the tunnel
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
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	anytls "github.com/evaneonf/caddy-anytls"
	M "github.com/sagernet/sing/common/metadata"
)

func init() {
	caddy.RegisterModule(&Outbound{})
}

var errNotProvisioned = errors.New("wireguard outbound not provisioned")

// Outbound routes AnyTLS egress through a userspace WireGuard tunnel, either
// configured inline or referenced by name from the global wireguard app.
//
// It is a stream-level outbound: caddy-anytls decodes each session locally
// and hands every TCP target and UDP flow to DialContext / OpenPacket. The
// outbound owns target resolution (through the tunnel's DNS) and the private
// target policy.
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

	// AllowPrivateTargets lets authenticated users reach private, loopback,
	// link-local and similar targets through the tunnel. It is off by
	// default: a full-tunnel exit usually sits on a home LAN, which every
	// proxy user could otherwise scan. This keeps the default caddy-anytls
	// enforced itself before v0.4.0. A domain that resolves to any private
	// address is refused as a whole.
	AllowPrivateTargets bool `json:"allow_private_targets,omitempty"`

	// mu guards tunnel and owned, which are set in Provision and cleared in
	// Cleanup while handler goroutines may still call
	// DialContext/OpenPacket during a config reload.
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

// HandleSession lets caddy-anytls decode the session locally and dispatch
// each of its streams through this outbound.
func (o *Outbound) HandleSession(_ context.Context, session *anytls.OutboundSession) error {
	return session.ServeLocal(o)
}

// DialContext opens a TCP connection to destination through the tunnel. A
// domain target is resolved by the tunnel's DNS, checked against the private
// target policy, and then dialed address by address within ctx's deadline.
func (o *Outbound) DialContext(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	tunnel, err := o.currentTunnel()
	if err != nil {
		return nil, err
	}
	addrs, err := resolveTarget(ctx, tunnel, destination, o.AllowPrivateTargets)
	if err != nil {
		return nil, err
	}
	return dialTarget(ctx, tunnel, addrs, destination.Port)
}

// OpenPacket opens a UDP socket on the tunnel for UDP-over-TCP relaying.
// Datagram targets are resolved and policy-checked per write; see
// Tunnel.ListenPacket for the dual-stack dispatch behavior.
func (o *Outbound) OpenPacket(ctx context.Context) (anytls.PacketConn, error) {
	tunnel, err := o.currentTunnel()
	if err != nil {
		return nil, err
	}
	conn, err := tunnel.ListenPacket(ctx, "udp", "")
	if err != nil {
		return nil, err
	}
	return newTunnelPacketConn(conn, tunnel, o.AllowPrivateTargets), nil
}

// currentTunnel returns the provisioned tunnel, or an error once Cleanup has
// released it.
func (o *Outbound) currentTunnel() (*Tunnel, error) {
	o.mu.RLock()
	tunnel := o.tunnel
	o.mu.RUnlock()
	if tunnel == nil {
		return nil, errNotProvisioned
	}
	return tunnel, nil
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
		case "allow_private_targets":
			// Bare directive means true; an explicit boolean is accepted too.
			value := true
			if d.NextArg() {
				parsed, err := strconv.ParseBool(d.Val())
				if err != nil {
					return d.Errf("parsing allow_private_targets: %v", err)
				}
				value = parsed
				if d.NextArg() {
					return d.ArgErr()
				}
			}
			o.AllowPrivateTargets = value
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
	_ anytls.Outbound       = (*Outbound)(nil)
	_ anytls.StreamOutbound = (*Outbound)(nil)
	_ anytls.PacketConn     = (*tunnelPacketConn)(nil)
)
