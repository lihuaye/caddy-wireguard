// Package wireguard provides a userspace WireGuard outbound for caddy-anytls.
//
// It registers under the caddy.listeners.anytls.outbounds namespace so that
// AnyTLS egress can be tunneled to another exit host (for example a home
// broadband server) instead of leaving directly from the machine that runs
// Caddy. The tunnel is implemented entirely in userspace with wireguard-go and
// a gVisor netstack, so it needs no kernel module, TUN device, or root.
//
// Build it into Caddy alongside caddy-anytls:
//
//	xcaddy build \
//	    --with github.com/evaneonf/caddy-anytls \
//	    --with github.com/lihuaye/caddy-wireguard
//
// Example Caddyfile:
//
//	anytls {
//	    user phone-1 strong-password
//	    outbound wireguard {
//	        private_key   <base64 client private key>
//	        peer_public_key <base64 server public key>
//	        endpoint      home.example.com:51820
//	        address       10.7.0.2
//	        allowed_ips   0.0.0.0/0 ::/0
//	        persistent_keepalive 25
//	    }
//	}
package caddywireguard

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func init() {
	caddy.RegisterModule(&Outbound{})
}

// Outbound routes AnyTLS egress through a userspace WireGuard tunnel.
type Outbound struct {
	// TunnelConfig holds the inline tunnel parameters. It is embedded
	// anonymously so the JSON config surface stays flat (identical to before
	// the tunnel core was extracted into its own type).
	TunnelConfig

	// mu guards tunnel, which is set in Provision and cleared in Cleanup while
	// handler goroutines may still call DialContext/ListenPacket during a
	// config reload.
	mu     sync.RWMutex
	tunnel *Tunnel
}

// CaddyModule returns the Caddy module information.
func (*Outbound) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.listeners.anytls.outbounds.wireguard",
		New: func() caddy.Module { return new(Outbound) },
	}
}

// Provision brings up the userspace WireGuard interface.
func (o *Outbound) Provision(ctx caddy.Context) error {
	logger := ctx.Logger(o)

	tunnel, err := o.TunnelConfig.buildTunnel(ctx, logger)
	if err != nil {
		return err
	}

	o.mu.Lock()
	o.tunnel = tunnel
	o.mu.Unlock()
	return nil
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

// Cleanup tears down the tunnel on config reload or shutdown.
func (o *Outbound) Cleanup() error {
	o.mu.Lock()
	tunnel := o.tunnel
	o.tunnel = nil
	o.mu.Unlock()
	if tunnel != nil {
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
		switch d.Val() {
		case "private_key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			o.PrivateKey = d.Val()
		case "peer_public_key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			o.PeerPublicKey = d.Val()
		case "preshared_key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			o.PresharedKey = d.Val()
		case "endpoint":
			if !d.NextArg() {
				return d.ArgErr()
			}
			o.Endpoint = d.Val()
		case "address", "addresses":
			values := d.RemainingArgs()
			if len(values) == 0 {
				return d.ArgErr()
			}
			o.Addresses = append(o.Addresses, values...)
		case "allowed_ips":
			values := d.RemainingArgs()
			if len(values) == 0 {
				return d.ArgErr()
			}
			o.AllowedIPs = append(o.AllowedIPs, values...)
		case "dns":
			values := d.RemainingArgs()
			if len(values) == 0 {
				return d.ArgErr()
			}
			o.DNS = append(o.DNS, values...)
		case "mtu":
			if !d.NextArg() {
				return d.ArgErr()
			}
			mtu, err := strconv.Atoi(d.Val())
			if err != nil {
				return d.Errf("parsing mtu: %v", err)
			}
			o.MTU = mtu
		case "persistent_keepalive", "keepalive":
			if !d.NextArg() {
				return d.ArgErr()
			}
			keepalive, err := strconv.Atoi(d.Val())
			if err != nil {
				return d.Errf("parsing persistent_keepalive: %v", err)
			}
			o.PersistentKeepalive = keepalive
		case "log_level":
			if !d.NextArg() {
				return d.ArgErr()
			}
			o.LogLevel = d.Val()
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
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
} = (*Outbound)(nil)
