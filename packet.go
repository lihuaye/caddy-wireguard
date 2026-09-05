package caddywireguard

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

const (
	// udpResolveTimeout bounds one in-tunnel DNS lookup for a UDP domain
	// target. WritePacket carries no context, so the lookup gets its own
	// budget.
	udpResolveTimeout = 5 * time.Second
	// udpTargetCacheTTL and udpTargetCacheSize bound the per-conn cache of
	// resolved UDP domain targets.
	udpTargetCacheTTL  = 30 * time.Second
	udpTargetCacheSize = 256
)

// tunnelPacketConn adapts a tunnel UDP socket to the anytls PacketConn
// contract: destinations arrive as M.Socksaddr and may be domain names. Those
// are resolved through the tunnel on write and cached briefly per conn, since
// netstack has no resolver cache and a UDP flow sends many datagrams to the
// same name.
type tunnelPacketConn struct {
	conn         net.PacketConn
	tunnel       *Tunnel
	allowPrivate bool
	now          func() time.Time

	mu    sync.Mutex
	cache map[string]resolvedTarget
}

type resolvedTarget struct {
	addr    netip.Addr
	expires time.Time
}

func newTunnelPacketConn(conn net.PacketConn, tunnel *Tunnel, allowPrivate bool) *tunnelPacketConn {
	return &tunnelPacketConn{
		conn:         conn,
		tunnel:       tunnel,
		allowPrivate: allowPrivate,
		now:          time.Now,
		cache:        make(map[string]resolvedTarget),
	}
}

// ReadPacket receives one datagram and reports its source.
func (c *tunnelPacketConn) ReadPacket(p []byte) (int, M.Socksaddr, error) {
	n, source, err := c.conn.ReadFrom(p)
	if err != nil {
		return 0, M.Socksaddr{}, err
	}
	return n, M.SocksaddrFromNet(source).Unwrap(), nil
}

// WritePacket sends one datagram to destination, resolving a domain target
// through the tunnel first.
func (c *tunnelPacketConn) WritePacket(p []byte, destination M.Socksaddr) error {
	addr, err := c.targetAddr(destination)
	if err != nil {
		return err
	}
	n, err := c.conn.WriteTo(p, &net.UDPAddr{IP: addr.AsSlice(), Port: int(destination.Port)})
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

// Close closes the tunnel socket, unblocking a pending ReadPacket.
func (c *tunnelPacketConn) Close() error {
	return c.conn.Close()
}

// targetAddr picks the address to send to: a literal target is only checked
// against the policy, a domain target is served from the cache or resolved
// through the tunnel.
func (c *tunnelPacketConn) targetAddr(destination M.Socksaddr) (netip.Addr, error) {
	if !destination.IsValid() || destination.Port == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s", errInvalidTarget, destination)
	}
	if destination.Addr.IsValid() {
		addrs, err := resolveTarget(context.Background(), c.tunnel, destination, c.allowPrivate)
		if err != nil {
			return netip.Addr{}, err
		}
		return addrs[0], nil
	}
	if addr, ok := c.cacheGet(destination.Fqdn); ok {
		return addr, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), udpResolveTimeout)
	defer cancel()
	addrs, err := resolveTarget(ctx, c.tunnel, destination, c.allowPrivate)
	if err != nil {
		return netip.Addr{}, err
	}
	c.cachePut(destination.Fqdn, addrs[0])
	return addrs[0], nil
}

func (c *tunnelPacketConn) cacheGet(name string) (netip.Addr, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.cache[name]
	if !ok {
		return netip.Addr{}, false
	}
	if !c.now().Before(entry.expires) {
		delete(c.cache, name)
		return netip.Addr{}, false
	}
	return entry.addr, true
}

// cachePut records a resolution. When the cache is full it first drops
// expired entries; if only live entries remain the new one is not cached
// rather than evicting a name still in use.
func (c *tunnelPacketConn) cachePut(name string, addr netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if len(c.cache) >= udpTargetCacheSize {
		for key, entry := range c.cache {
			if !now.Before(entry.expires) {
				delete(c.cache, key)
			}
		}
		if len(c.cache) >= udpTargetCacheSize {
			return
		}
	}
	c.cache[name] = resolvedTarget{addr: addr, expires: now.Add(udpTargetCacheTTL)}
}
