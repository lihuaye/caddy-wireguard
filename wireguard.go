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
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func init() {
	caddy.RegisterModule(&Outbound{})
}

// Outbound routes AnyTLS egress through a userspace WireGuard tunnel.
type Outbound struct {
	// PrivateKey is this peer's WireGuard private key (base64, as produced by
	// `wg genkey`; hex is also accepted).
	PrivateKey string `json:"private_key,omitempty"`
	// PeerPublicKey is the remote (exit) peer's public key.
	PeerPublicKey string `json:"peer_public_key,omitempty"`
	// PresharedKey is the optional symmetric preshared key.
	PresharedKey string `json:"preshared_key,omitempty"`
	// Endpoint is the remote peer's UDP endpoint as host:port. The host is
	// resolved once at provision time.
	Endpoint string `json:"endpoint,omitempty"`
	// Addresses are the tunnel interface addresses assigned to this peer. A
	// "/prefix" suffix is accepted and ignored.
	Addresses []string `json:"addresses,omitempty"`
	// AllowedIPs are the destination ranges routed into the tunnel. Defaults to
	// 0.0.0.0/0 and ::/0 (full tunnel).
	AllowedIPs []string `json:"allowed_ips,omitempty"`
	// DNS are optional resolvers reachable inside the tunnel, used by netstack
	// when DialContext is given a hostname.
	DNS []string `json:"dns,omitempty"`
	// MTU of the tunnel interface. Defaults to 1420.
	MTU int `json:"mtu,omitempty"`
	// PersistentKeepalive is the keepalive interval in seconds. 0 disables it.
	PersistentKeepalive int `json:"persistent_keepalive,omitempty"`
	// LogLevel is one of "silent", "error" (default) or "verbose".
	LogLevel string `json:"log_level,omitempty"`

	// mu guards device/net, which are set in Provision and cleared in Cleanup
	// while handler goroutines may still call DialContext/ListenPacket during a
	// config reload. localAddrs is written once in Provision and only read
	// afterwards, so it needs no locking.
	mu         sync.RWMutex
	device     *device.Device
	net        *netstack.Net
	localAddrs []netip.Addr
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

	privateKey, err := decodeKey(o.PrivateKey)
	if err != nil {
		return fmt.Errorf("private_key: %w", err)
	}
	peerPublicKey, err := decodeKey(o.PeerPublicKey)
	if err != nil {
		return fmt.Errorf("peer_public_key: %w", err)
	}
	var presharedKey string
	if o.PresharedKey != "" {
		presharedKey, err = decodeKey(o.PresharedKey)
		if err != nil {
			return fmt.Errorf("preshared_key: %w", err)
		}
	}

	if len(o.Addresses) == 0 {
		return fmt.Errorf("at least one tunnel address is required")
	}
	o.localAddrs, err = parseAddresses(o.Addresses)
	if err != nil {
		return err
	}
	if len(o.localAddrs) == 0 {
		return fmt.Errorf("no valid tunnel address in %q", strings.Join(o.Addresses, " "))
	}
	dnsAddrs, err := parseAddresses(o.DNS)
	if err != nil {
		return fmt.Errorf("dns: %w", err)
	}

	endpoint, err := o.resolveEndpoint(ctx)
	if err != nil {
		return err
	}

	allowedIPs := o.AllowedIPs
	if len(allowedIPs) == 0 {
		allowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	if err := validateCIDRs(allowedIPs); err != nil {
		return fmt.Errorf("allowed_ips: %w", err)
	}

	mtu := o.MTU
	if mtu <= 0 {
		mtu = 1420
	}

	tunDevice, tnet, err := netstack.CreateNetTUN(o.localAddrs, dnsAddrs, mtu)
	if err != nil {
		return fmt.Errorf("create netstack tun: %w", err)
	}

	dev := device.NewDevice(tunDevice, conn.NewDefaultBind(), device.NewLogger(logLevel(o.LogLevel), "anytls-wireguard "))
	if err := dev.IpcSet(uapiConfig(privateKey, peerPublicKey, presharedKey, endpoint, o.PersistentKeepalive, allowedIPs)); err != nil {
		dev.Close()
		return fmt.Errorf("configure wireguard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("bring up wireguard device: %w", err)
	}

	o.mu.Lock()
	o.device = dev
	o.net = tnet
	o.mu.Unlock()
	logger.Info("wireguard outbound ready",
		zap.String("endpoint", endpoint.String()),
		zap.String("addresses", strings.Join(o.Addresses, ",")),
	)
	return nil
}

// DialContext opens a TCP connection through the tunnel.
func (o *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	o.mu.RLock()
	tnet := o.net
	o.mu.RUnlock()
	if tnet == nil {
		return nil, fmt.Errorf("wireguard outbound not provisioned")
	}
	return tnet.DialContext(ctx, network, address)
}

// ListenPacket opens a UDP socket on the tunnel for UDP-over-TCP relaying.
//
// A netstack UDP socket is bound to a single address family, so a tunnel that
// has both an IPv4 and an IPv6 address gets one socket per family wrapped in a
// packet conn that dispatches each WriteTo by destination family; single-family
// tunnels return the bare socket. This keeps UoT working for whichever families
// the tunnel actually has a source address for.
func (o *Outbound) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	o.mu.RLock()
	tnet := o.net
	localAddrs := o.localAddrs
	o.mu.RUnlock()
	if tnet == nil {
		return nil, fmt.Errorf("wireguard outbound not provisioned")
	}

	v4Addr, v6Addr := firstOfEachFamily(localAddrs)

	var v4, v6 net.PacketConn
	var err error
	if v4Addr.IsValid() {
		if v4, err = tnet.ListenUDP(&net.UDPAddr{IP: v4Addr.AsSlice()}); err != nil {
			return nil, fmt.Errorf("listen udp on %s: %w", v4Addr, err)
		}
	}
	if v6Addr.IsValid() {
		if v6, err = tnet.ListenUDP(&net.UDPAddr{IP: v6Addr.AsSlice()}); err != nil {
			if v4 != nil {
				_ = v4.Close()
			}
			return nil, fmt.Errorf("listen udp on %s: %w", v6Addr, err)
		}
	}

	switch {
	case v4 != nil && v6 != nil:
		return newDualStackPacketConn(v4, v6), nil
	case v6 != nil:
		return v6, nil
	default:
		return v4, nil
	}
}

// Cleanup tears down the tunnel on config reload or shutdown.
func (o *Outbound) Cleanup() error {
	o.mu.Lock()
	dev := o.device
	o.device = nil
	o.net = nil
	o.mu.Unlock()
	if dev != nil {
		dev.Close() // closes the netstack; in-flight dials on it fail fast
	}
	return nil
}

func firstOfEachFamily(addrs []netip.Addr) (v4, v6 netip.Addr) {
	for _, addr := range addrs {
		addr = addr.Unmap()
		if addr.Is4() && !v4.IsValid() {
			v4 = addr
		} else if addr.Is6() && !v6.IsValid() {
			v6 = addr
		}
	}
	return v4, v6
}

func (o *Outbound) resolveEndpoint(ctx context.Context) (netip.AddrPort, error) {
	host, portString, err := net.SplitHostPort(o.Endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q: %w", o.Endpoint, err)
	}
	port, err := strconv.ParseUint(portString, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint port %q: %w", portString, err)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		return netip.AddrPortFrom(addr, uint16(port)), nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: no addresses", host)
	}
	return netip.AddrPortFrom(pickEndpointAddr(addrs), uint16(port)), nil
}

// pickEndpointAddr chooses one endpoint address from a resolver result. It
// prefers an IPv4 result: a WireGuard endpoint can only be one address, and RFC
// 6724 tends to put AAAA first, so on an IPv4-only host an AAAA-first answer
// would silently yield an unreachable endpoint and a dead tunnel. IPv4 is
// reachable from a dual-stack host too; if only IPv6 resolves it is used as-is.
func pickEndpointAddr(addrs []netip.Addr) netip.Addr {
	for _, addr := range addrs {
		if addr.Unmap().Is4() {
			return addr.Unmap()
		}
	}
	return addrs[0].Unmap()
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

func uapiConfig(privateKey, peerPublicKey, presharedKey string, endpoint netip.AddrPort, keepalive int, allowedIPs []string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "private_key=%s\n", privateKey)
	fmt.Fprintf(&sb, "public_key=%s\n", peerPublicKey)
	if presharedKey != "" {
		fmt.Fprintf(&sb, "preshared_key=%s\n", presharedKey)
	}
	fmt.Fprintf(&sb, "endpoint=%s\n", endpoint.String())
	if keepalive > 0 {
		fmt.Fprintf(&sb, "persistent_keepalive_interval=%d\n", keepalive)
	}
	for _, cidr := range allowedIPs {
		fmt.Fprintf(&sb, "allowed_ip=%s\n", cidr)
	}
	return sb.String()
}

// decodeKey accepts a WireGuard key in standard base64 or hex and returns it as
// the 64-character hex string the UAPI expects.
func decodeKey(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("key must not be empty")
	}
	if raw, err := base64.StdEncoding.DecodeString(value); err == nil && len(raw) == 32 {
		return hex.EncodeToString(raw), nil
	}
	if raw, err := hex.DecodeString(value); err == nil && len(raw) == 32 {
		return hex.EncodeToString(raw), nil
	}
	return "", fmt.Errorf("key must be a 32-byte base64 or hex value")
}

func parseAddresses(values []string) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			addrs = append(addrs, prefix.Addr())
			continue
		}
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", value, err)
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

func validateCIDRs(values []string) error {
	for _, value := range values {
		if _, err := netip.ParsePrefix(value); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", value, err)
		}
	}
	return nil
}

func logLevel(name string) int {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "silent", "none", "off":
		return device.LogLevelSilent
	case "verbose", "debug":
		return device.LogLevelVerbose
	default:
		return device.LogLevelError
	}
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
