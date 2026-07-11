package caddywireguard

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// fakePacketConn records WriteTo destinations and lets a test inject reads.
type fakePacketConn struct {
	local   net.Addr
	writes  chan net.Addr
	reads   chan received
	mu      sync.Mutex
	closed  bool
	closeCh chan struct{}
}

func newFakePacketConn(local string) *fakePacketConn {
	return &fakePacketConn{
		local:   &net.UDPAddr{IP: net.ParseIP(local), Port: 0},
		writes:  make(chan net.Addr, 8),
		reads:   make(chan received, 8),
		closeCh: make(chan struct{}),
	}
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-f.closeCh:
		return 0, nil, net.ErrClosed
	case r := <-f.reads:
		return copy(p, r.data), r.addr, nil
	}
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-f.closeCh:
		return 0, net.ErrClosed
	default:
	}
	f.writes <- addr
	return len(p), nil
}

func (f *fakePacketConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.closeCh)
	}
	return nil
}

func (f *fakePacketConn) LocalAddr() net.Addr                { return f.local }
func (f *fakePacketConn) SetDeadline(t time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestFirstOfEachFamily(t *testing.T) {
	v4, v6 := firstOfEachFamily([]netip.Addr{
		netip.MustParseAddr("fd00::2"),
		netip.MustParseAddr("10.7.0.2"),
		netip.MustParseAddr("10.7.0.3"),
	})
	if v4 != netip.MustParseAddr("10.7.0.2") {
		t.Fatalf("v4 = %v, want 10.7.0.2", v4)
	}
	if v6 != netip.MustParseAddr("fd00::2") {
		t.Fatalf("v6 = %v, want fd00::2", v6)
	}

	v4, v6 = firstOfEachFamily([]netip.Addr{netip.MustParseAddr("10.7.0.2")})
	if !v4.IsValid() || v6.IsValid() {
		t.Fatalf("single-family: v4=%v v6=%v", v4, v6)
	}
}

func TestPickEndpointAddrPrefersIPv4(t *testing.T) {
	// AAAA first, A second — must pick the IPv4 address.
	got := pickEndpointAddr([]netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("203.0.113.10"),
	})
	if got != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("pickEndpointAddr = %v, want 203.0.113.10", got)
	}

	// IPv6-only result is used as-is.
	got = pickEndpointAddr([]netip.Addr{netip.MustParseAddr("2001:db8::1")})
	if got != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("pickEndpointAddr = %v, want 2001:db8::1", got)
	}
}

func TestAddrIsIPv6(t *testing.T) {
	if !addrIsIPv6(&net.UDPAddr{IP: net.ParseIP("2001:db8::1")}) {
		t.Fatal("expected IPv6 for 2001:db8::1")
	}
	if addrIsIPv6(&net.UDPAddr{IP: net.ParseIP("203.0.113.10")}) {
		t.Fatal("expected IPv4 for 203.0.113.10")
	}
}

func TestDualStackPacketConnDispatchesByFamily(t *testing.T) {
	v4 := newFakePacketConn("10.7.0.2")
	v6 := newFakePacketConn("fd00::2")
	conn := newDualStackPacketConn(v4, v6)
	defer closeQuietly(conn)

	if _, err := conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}); err != nil {
		t.Fatalf("WriteTo(v4) error = %v", err)
	}
	if _, err := conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}); err != nil {
		t.Fatalf("WriteTo(v6) error = %v", err)
	}

	select {
	case got := <-v4.writes:
		if h := got.(*net.UDPAddr).IP.String(); h != "8.8.8.8" {
			t.Fatalf("v4 socket got %s, want 8.8.8.8", h)
		}
	default:
		t.Fatal("IPv4 destination was not routed to the IPv4 socket")
	}
	select {
	case got := <-v6.writes:
		if h := got.(*net.UDPAddr).IP.String(); h != "2001:4860:4860::8888" {
			t.Fatalf("v6 socket got %s, want 2001:4860:4860::8888", h)
		}
	default:
		t.Fatal("IPv6 destination was not routed to the IPv6 socket")
	}
}

func TestDualStackPacketConnMergesReads(t *testing.T) {
	v4 := newFakePacketConn("10.7.0.2")
	v6 := newFakePacketConn("fd00::2")
	conn := newDualStackPacketConn(v4, v6)
	defer closeQuietly(conn)

	v6.reads <- received{data: []byte("hello"), addr: &net.UDPAddr{IP: net.ParseIP("2001:db8::9"), Port: 53}}

	buf := make([]byte, 16)
	n, addr, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom() error = %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Fatalf("ReadFrom() = %q, want hello", buf[:n])
	}
	if addr.(*net.UDPAddr).IP.String() != "2001:db8::9" {
		t.Fatalf("ReadFrom() addr = %v", addr)
	}
}

func closeQuietly(c net.PacketConn) { _ = c.Close() }
