package caddywireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// privateTargetPrefixes lists the ranges treated as private targets on top of
// the netip classification methods. It mirrors the set caddy-anytls enforced
// itself before v0.4.0 moved target policy into the outbounds.
var privateTargetPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

var (
	errInvalidTarget       = errors.New("invalid target")
	errPrivateTargetDenied = errors.New("private target denied")
	errNoSuitableTarget    = errors.New("no target address matches the tunnel's address families")
)

// minDialShare is the smallest slice of the deadline one dial attempt gets
// when several addresses share it, matching net.Dialer's floor.
const minDialShare = 2 * time.Second

// isPrivateTarget reports whether addr is private, loopback, link-local,
// unspecified, multicast, or inside one of privateTargetPrefixes.
func isPrivateTarget(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, prefix := range privateTargetPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// resolveTarget turns destination into the addresses the tunnel may dial, in
// resolver order. Domain targets are resolved through the tunnel's DNS.
// Unless allowPrivate is set, a target that resolves to any private address
// is rejected as a whole, so a mixed answer cannot slip a private address
// past the check. Addresses of a family the tunnel has no source address for
// are dropped afterwards.
func resolveTarget(ctx context.Context, tunnel *Tunnel, destination M.Socksaddr, allowPrivate bool) ([]netip.Addr, error) {
	if !destination.IsValid() || destination.Port == 0 {
		return nil, fmt.Errorf("%w: %s", errInvalidTarget, destination)
	}

	var addrs []netip.Addr
	if destination.Addr.IsValid() {
		addrs = []netip.Addr{destination.Addr.Unmap()}
	} else {
		resolved, err := tunnel.LookupNetIP(ctx, "ip", destination.Fqdn)
		if err != nil {
			return nil, fmt.Errorf("resolving %s through tunnel: %w", destination.Fqdn, err)
		}
		addrs = resolved
	}

	if !allowPrivate {
		for _, addr := range addrs {
			if isPrivateTarget(addr) {
				return nil, fmt.Errorf("%w: %s resolves to %s", errPrivateTargetDenied, destination, addr)
			}
		}
	}

	v4, v6 := tunnel.families()
	usable := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if (addr.Is4() && v4) || (addr.Is6() && v6) {
			usable = append(usable, addr)
		}
	}
	if len(usable) == 0 {
		return nil, fmt.Errorf("%w: %s", errNoSuitableTarget, destination)
	}
	return usable, nil
}

// dialTarget dials addrs in order and returns the first connection that
// succeeds. Each attempt gets an even share of the remaining deadline, so one
// silent address cannot consume the whole budget before the next is tried.
func dialTarget(ctx context.Context, tunnel *Tunnel, addrs []netip.Addr, port uint16) (net.Conn, error) {
	var firstErr error
	for i, addr := range addrs {
		if err := ctx.Err(); err != nil {
			if firstErr != nil {
				return nil, firstErr
			}
			return nil, err
		}
		attemptCtx, cancel := attemptContext(ctx, len(addrs)-i)
		conn, err := tunnel.dialTCP(attemptCtx, netip.AddrPortFrom(addr, port))
		cancel() // netstack only consults ctx while connecting
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

// attemptContext bounds one dial attempt to its share of the remaining
// deadline: the time left divided by the attempts still to make, but never
// less than minDialShare unless less than that remains. The last attempt
// keeps the full remaining deadline. Without a deadline it only adds a
// cancel.
func attemptContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remaining <= 1 {
		return context.WithCancel(ctx)
	}
	left := time.Until(deadline)
	share := left / time.Duration(remaining)
	if share < minDialShare {
		share = min(minDialShare, left)
	}
	return context.WithTimeout(ctx, share)
}
