package caddywireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// TunnelConfig holds the parameters of a userspace WireGuard tunnel. It is the
// shared configuration surface for every module that owns or references a
// tunnel; Outbound embeds it anonymously so its JSON config stays flat.
type TunnelConfig struct {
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
}

// Tunnel is a running userspace WireGuard interface backed by a gVisor
// netstack. Its fields are set once by buildTunnel and are read-only
// afterwards; Close tears down the device and, with it, the netstack.
type Tunnel struct {
	device     *device.Device
	net        *netstack.Net
	localAddrs []netip.Addr
}

// isZero reports whether every tunnel option is unset. It backs the mutual
// exclusion between an inline tunnel configuration and a reference to a named
// tunnel in the wireguard app; it must check every TunnelConfig field, so keep
// it in sync when fields are added.
func (c *TunnelConfig) isZero() bool {
	return c.PrivateKey == "" &&
		c.PeerPublicKey == "" &&
		c.PresharedKey == "" &&
		c.Endpoint == "" &&
		len(c.Addresses) == 0 &&
		len(c.AllowedIPs) == 0 &&
		len(c.DNS) == 0 &&
		c.MTU == 0 &&
		c.PersistentKeepalive == 0 &&
		c.LogLevel == ""
}

// unmarshalCaddyfileOption parses the tunnel option at the dispenser's current
// token into c. It is the single source of truth for the tunnel option set,
// shared by every Caddyfile surface that configures a tunnel (the global
// wireguard app block and the anytls outbound block). It returns false —
// leaving the dispenser at the same token — when the current token is not a
// tunnel option, so callers can handle their own additional options or emit a
// context-specific error.
func (c *TunnelConfig) unmarshalCaddyfileOption(d *caddyfile.Dispenser) (bool, error) {
	switch d.Val() {
	case "private_key":
		if !d.NextArg() {
			return true, d.ArgErr()
		}
		c.PrivateKey = d.Val()
	case "peer_public_key":
		if !d.NextArg() {
			return true, d.ArgErr()
		}
		c.PeerPublicKey = d.Val()
	case "preshared_key":
		if !d.NextArg() {
			return true, d.ArgErr()
		}
		c.PresharedKey = d.Val()
	case "endpoint":
		if !d.NextArg() {
			return true, d.ArgErr()
		}
		c.Endpoint = d.Val()
	case "address", "addresses":
		values := d.RemainingArgs()
		if len(values) == 0 {
			return true, d.ArgErr()
		}
		c.Addresses = append(c.Addresses, values...)
	case "allowed_ips":
		values := d.RemainingArgs()
		if len(values) == 0 {
			return true, d.ArgErr()
		}
		c.AllowedIPs = append(c.AllowedIPs, values...)
	case "dns":
		values := d.RemainingArgs()
		if len(values) == 0 {
			return true, d.ArgErr()
		}
		c.DNS = append(c.DNS, values...)
	case "mtu":
		if !d.NextArg() {
			return true, d.ArgErr()
		}
		mtu, err := strconv.Atoi(d.Val())
		if err != nil {
			return true, d.Errf("parsing mtu: %v", err)
		}
		c.MTU = mtu
	case "persistent_keepalive", "keepalive":
		if !d.NextArg() {
			return true, d.ArgErr()
		}
		keepalive, err := strconv.Atoi(d.Val())
		if err != nil {
			return true, d.Errf("parsing persistent_keepalive: %v", err)
		}
		c.PersistentKeepalive = keepalive
	case "log_level":
		if !d.NextArg() {
			return true, d.ArgErr()
		}
		c.LogLevel = d.Val()
	default:
		return false, nil
	}
	return true, nil
}

// buildTunnel brings up a userspace WireGuard interface from the config. The
// returned Tunnel is fully operational; the caller owns it and must Close it.
func (c *TunnelConfig) buildTunnel(ctx caddy.Context, logger *zap.Logger) (*Tunnel, error) {
	privateKey, err := decodeKey(c.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private_key: %w", err)
	}
	peerPublicKey, err := decodeKey(c.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("peer_public_key: %w", err)
	}
	var presharedKey string
	if c.PresharedKey != "" {
		presharedKey, err = decodeKey(c.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("preshared_key: %w", err)
		}
	}

	if len(c.Addresses) == 0 {
		return nil, errors.New("at least one tunnel address is required")
	}
	localAddrs, err := parseAddresses(c.Addresses)
	if err != nil {
		return nil, err
	}
	if len(localAddrs) == 0 {
		return nil, fmt.Errorf("no valid tunnel address in %q", strings.Join(c.Addresses, " "))
	}
	dnsAddrs, err := effectiveDNS(c.DNS)
	if err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}

	endpoint, err := c.resolveEndpoint(ctx)
	if err != nil {
		return nil, err
	}

	allowedIPs := c.AllowedIPs
	if len(allowedIPs) == 0 {
		allowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	if err := validateCIDRs(allowedIPs); err != nil {
		return nil, fmt.Errorf("allowed_ips: %w", err)
	}

	mtu := c.MTU
	if mtu <= 0 {
		mtu = 1420
	}

	tunDevice, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("create netstack tun: %w", err)
	}

	dev := device.NewDevice(tunDevice, conn.NewDefaultBind(), device.NewLogger(logLevel(c.LogLevel), "caddy-wireguard "))
	if err := dev.IpcSet(uapiConfig(privateKey, peerPublicKey, presharedKey, endpoint, c.PersistentKeepalive, allowedIPs)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure wireguard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring up wireguard device: %w", err)
	}

	logger.Info("wireguard tunnel ready",
		zap.String("endpoint", endpoint.String()),
		zap.String("addresses", strings.Join(c.Addresses, ",")),
	)
	return &Tunnel{device: dev, net: tnet, localAddrs: localAddrs}, nil
}

// DialContext opens a TCP connection through the tunnel. A hostname is
// resolved by netstack against the tunnel's DNS servers.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.net.DialContext(ctx, network, address)
}

// dialTCP opens a TCP connection to an already-resolved address through the
// tunnel. ctx only bounds the connect; the returned connection outlives it.
func (t *Tunnel) dialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	conn, err := t.net.DialContextTCPAddrPort(ctx, addr)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// families reports which address families the tunnel has a source address
// for. Targets of another family are unreachable through it.
func (t *Tunnel) families() (v4, v6 bool) {
	v4Addr, v6Addr := firstOfEachFamily(t.localAddrs)
	return v4Addr.IsValid(), v6Addr.IsValid()
}

// LookupNetIP resolves host through the tunnel's netstack, sending DNS queries
// to the tunnel's configured DNS servers so name resolution shares the tunnel
// egress path instead of leaking to the Caddy host's resolver. The anytls
// outbound resolves its targets with it before applying policy. It follows
// net.Resolver.LookupNetIP network semantics: "ip" returns both families,
// "ip4"/"ip6" restrict to one. A literal IP is returned as-is by netstack
// without a DNS round-trip.
func (t *Tunnel) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	hosts, err := t.net.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(hosts))
	for _, h := range hosts {
		addr, parseErr := netip.ParseAddr(h)
		if parseErr != nil {
			continue
		}
		addr = addr.Unmap()
		switch network {
		case "ip4":
			if !addr.Is4() {
				continue
			}
		case "ip6":
			if !addr.Is6() {
				continue
			}
		}
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return nil, &net.DNSError{Err: "no suitable address found", Name: host, IsNotFound: true}
	}
	return addrs, nil
}

// ListenPacket opens a UDP socket on the tunnel.
//
// A netstack UDP socket is bound to a single address family, so a tunnel that
// has both an IPv4 and an IPv6 address gets one socket per family wrapped in a
// packet conn that dispatches each WriteTo by destination family; single-family
// tunnels return the bare socket. This keeps UoT working for whichever families
// the tunnel actually has a source address for.
func (t *Tunnel) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	v4Addr, v6Addr := firstOfEachFamily(t.localAddrs)

	var v4, v6 net.PacketConn
	var err error
	if v4Addr.IsValid() {
		if v4, err = t.net.ListenUDP(&net.UDPAddr{IP: v4Addr.AsSlice()}); err != nil {
			return nil, fmt.Errorf("listen udp on %s: %w", v4Addr, err)
		}
	}
	if v6Addr.IsValid() {
		if v6, err = t.net.ListenUDP(&net.UDPAddr{IP: v6Addr.AsSlice()}); err != nil {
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

// Close tears down the tunnel device and its netstack; in-flight dials on it
// fail fast.
func (t *Tunnel) Close() error {
	t.device.Close()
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

func (c *TunnelConfig) resolveEndpoint(ctx context.Context) (netip.AddrPort, error) {
	host, portString, err := net.SplitHostPort(c.Endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q: %w", c.Endpoint, err)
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
		return "", errors.New("key must not be empty")
	}
	if raw, err := base64.StdEncoding.DecodeString(value); err == nil && len(raw) == 32 {
		return hex.EncodeToString(raw), nil
	}
	if raw, err := hex.DecodeString(value); err == nil && len(raw) == 32 {
		return hex.EncodeToString(raw), nil
	}
	return "", errors.New("key must be a 32-byte base64 or hex value")
}

// defaultTunnelDNS lists the resolvers used when a tunnel sets no dns. Target
// hostname resolution (the anytls outbound's targets and reverse_proxy
// upstreams) runs through the tunnel, so without any resolver every hostname
// lookup would fail. These public resolvers are reachable over the default
// full-tunnel allowed_ips; a tunnel that narrows allowed_ips to exclude them,
// or that only ever dials literal IPs, can set its own dns or ignore this.
var defaultTunnelDNS = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("8.8.8.8"),
}

// effectiveDNS parses the configured dns resolvers, falling back to
// defaultTunnelDNS when none are set.
func effectiveDNS(configured []string) ([]netip.Addr, error) {
	addrs, err := parseAddresses(configured)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return slices.Clone(defaultTunnelDNS), nil
	}
	return addrs, nil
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
