package caddywireguard

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// shortWritePacketConn reports one byte fewer than written.
type shortWritePacketConn struct {
	net.PacketConn
}

func (c shortWritePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if err != nil {
		return 0, err
	}
	return n - 1, nil
}

func TestTunnelPacketConnWritePacketLiteral(t *testing.T) {
	tests := []struct {
		name         string
		destination  M.Socksaddr
		allowPrivate bool
		wantIP       string
		wantErr      error
	}{
		{name: "public", destination: M.ParseSocksaddr("1.1.1.1:53"), wantIP: "1.1.1.1"},
		{name: "private denied by default", destination: M.ParseSocksaddr("10.7.0.1:53"), wantErr: errPrivateTargetDenied},
		{name: "private allowed", destination: M.ParseSocksaddr("10.7.0.1:53"), allowPrivate: true, wantIP: "10.7.0.1"},
		{name: "v6 on v4-only tunnel", destination: M.ParseSocksaddr("[2001:4860:4860::8888]:53"), wantErr: errNoSuitableTarget},
		{name: "port zero", destination: M.ParseSocksaddr("1.1.1.1:0"), wantErr: errInvalidTarget},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inner := newFakePacketConn("10.7.0.2")
			pc := newTunnelPacketConn(inner, policyTunnel("10.7.0.2"), tt.allowPrivate)

			err := pc.WritePacket([]byte("ping"), tt.destination)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("WritePacket() error = %v, want %v", err, tt.wantErr)
				}
				if len(inner.writes) != 0 {
					t.Fatalf("WriteTo was called %d times for a rejected target", len(inner.writes))
				}
				return
			}
			if err != nil {
				t.Fatalf("WritePacket() error = %v", err)
			}
			var written net.Addr
			select {
			case written = <-inner.writes:
			default:
				t.Fatal("WriteTo was not called")
			}
			got, ok := written.(*net.UDPAddr)
			if !ok {
				t.Fatalf("WriteTo addr = %T, want *net.UDPAddr", written)
			}
			if !got.IP.Equal(net.ParseIP(tt.wantIP)) || got.Port != int(tt.destination.Port) {
				t.Fatalf("WriteTo addr = %v, want %s:%d", got, tt.wantIP, tt.destination.Port)
			}
		})
	}
}

func TestTunnelPacketConnWritePacketShortWrite(t *testing.T) {
	inner := shortWritePacketConn{newFakePacketConn("10.7.0.2")}
	pc := newTunnelPacketConn(inner, policyTunnel("10.7.0.2"), false)
	if err := pc.WritePacket([]byte("ping"), M.ParseSocksaddr("1.1.1.1:53")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("WritePacket() error = %v, want %v", err, io.ErrShortWrite)
	}
}

func TestTunnelPacketConnReadPacketUnwrapsSource(t *testing.T) {
	inner := newFakePacketConn("10.7.0.2")
	// A 16-byte IPv4-mapped form, as a socket may report it.
	inner.reads <- received{data: []byte("pong"), addr: &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}}
	pc := newTunnelPacketConn(inner, policyTunnel("10.7.0.2"), false)

	buf := make([]byte, 16)
	n, source, err := pc.ReadPacket(buf)
	if err != nil {
		t.Fatalf("ReadPacket() error = %v", err)
	}
	if string(buf[:n]) != "pong" {
		t.Fatalf("ReadPacket() payload = %q, want pong", buf[:n])
	}
	if want := M.ParseSocksaddr("1.1.1.1:53"); source != want {
		t.Fatalf("ReadPacket() source = %v, want %v", source, want)
	}
	if !source.Addr.Is4() {
		t.Fatalf("ReadPacket() source %v is not a plain IPv4 address", source.Addr)
	}
}

func TestTunnelPacketConnCache(t *testing.T) {
	pc := newTunnelPacketConn(newFakePacketConn("10.7.0.2"), policyTunnel("10.7.0.2"), false)
	now := time.Unix(1_700_000_000, 0)
	pc.now = func() time.Time { return now }
	addr := netip.MustParseAddr("1.1.1.1")

	pc.cachePut("example.com", addr)
	if got, ok := pc.cacheGet("example.com"); !ok || got != addr {
		t.Fatalf("cacheGet(fresh) = %v, %v; want %v, true", got, ok, addr)
	}

	now = now.Add(udpTargetCacheTTL)
	if got, ok := pc.cacheGet("example.com"); ok {
		t.Fatalf("cacheGet(expired) = %v, true; want a miss", got)
	}

	// A cache full of live entries does not take new names.
	for i := range udpTargetCacheSize {
		pc.cachePut(fmt.Sprintf("host%d.example", i), addr)
	}
	pc.cachePut("late.example", addr)
	if _, ok := pc.cacheGet("late.example"); ok {
		t.Fatal("cacheGet(late) hit while the cache was full of live entries")
	}

	// Once the live entries expire they are evicted to make room.
	now = now.Add(udpTargetCacheTTL)
	pc.cachePut("late.example", addr)
	if _, ok := pc.cacheGet("late.example"); !ok {
		t.Fatal("cacheGet(late) missed after expired entries should have been evicted")
	}
	if len(pc.cache) != 1 {
		t.Fatalf("cache holds %d entries after eviction, want 1", len(pc.cache))
	}
}

func TestTunnelPacketConnCloseClosesSocket(t *testing.T) {
	inner := newFakePacketConn("10.7.0.2")
	pc := newTunnelPacketConn(inner, policyTunnel("10.7.0.2"), false)
	if err := pc.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	inner.mu.Lock()
	closed := inner.closed
	inner.mu.Unlock()
	if !closed {
		t.Fatal("Close() did not close the tunnel socket")
	}
}
