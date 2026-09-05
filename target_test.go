package caddywireguard

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// policyTunnel builds a Tunnel with only the fields the target policy reads.
// Literal targets never touch the netstack, so no device is needed.
func policyTunnel(addrs ...string) *Tunnel {
	tunnel := &Tunnel{}
	for _, addr := range addrs {
		tunnel.localAddrs = append(tunnel.localAddrs, netip.MustParseAddr(addr))
	}
	return tunnel
}

func TestIsPrivateTarget(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"10.0.0.1", true},
		{"172.16.5.4", true},
		{"192.168.1.1", true},
		{"100.64.1.1", true},
		{"127.0.0.1", true},
		{"169.254.169.254", true},
		{"0.0.0.0", true},
		{"224.0.0.1", true},
		{"::1", true},
		{"::", true},
		{"fe80::1", true},
		{"fd00::1", true},
		{"ff02::1", true},
		{"::ffff:10.0.0.1", true},
		{"1.1.1.1", false},
		{"8.8.8.8", false},
		{"2001:4860:4860::8888", false},
		{"::ffff:1.1.1.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			if got := isPrivateTarget(netip.MustParseAddr(tt.addr)); got != tt.want {
				t.Fatalf("isPrivateTarget(%s) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

func TestResolveTargetLiteral(t *testing.T) {
	v4Only := policyTunnel("10.7.0.2")
	dual := policyTunnel("10.7.0.2", "fd00::2")

	tests := []struct {
		name         string
		tunnel       *Tunnel
		destination  M.Socksaddr
		allowPrivate bool
		want         []netip.Addr
		wantErr      error
	}{
		{
			name:        "public v4",
			tunnel:      v4Only,
			destination: M.ParseSocksaddr("1.1.1.1:443"),
			want:        []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		},
		{
			name:        "private denied by default",
			tunnel:      v4Only,
			destination: M.ParseSocksaddr("10.7.0.1:80"),
			wantErr:     errPrivateTargetDenied,
		},
		{
			name:         "private allowed",
			tunnel:       v4Only,
			destination:  M.ParseSocksaddr("10.7.0.1:80"),
			allowPrivate: true,
			want:         []netip.Addr{netip.MustParseAddr("10.7.0.1")},
		},
		{
			name:        "v6 on v4-only tunnel",
			tunnel:      v4Only,
			destination: M.ParseSocksaddr("[2001:4860:4860::8888]:53"),
			wantErr:     errNoSuitableTarget,
		},
		{
			name:        "v6 on dual-stack tunnel",
			tunnel:      dual,
			destination: M.ParseSocksaddr("[2001:4860:4860::8888]:53"),
			want:        []netip.Addr{netip.MustParseAddr("2001:4860:4860::8888")},
		},
		{
			name:        "v4-mapped is unmapped",
			tunnel:      v4Only,
			destination: M.ParseSocksaddr("[::ffff:1.1.1.1]:443"),
			want:        []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		},
		{
			name:        "port zero",
			tunnel:      v4Only,
			destination: M.ParseSocksaddr("1.1.1.1:0"),
			wantErr:     errInvalidTarget,
		},
		{
			name:        "empty",
			tunnel:      v4Only,
			destination: M.Socksaddr{},
			wantErr:     errInvalidTarget,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveTarget(t.Context(), tt.tunnel, tt.destination, tt.allowPrivate)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("resolveTarget() error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveTarget() error = %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("resolveTarget() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAttemptContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()

		tests := []struct {
			name      string
			remaining int
			want      time.Duration
		}{
			{name: "even share", remaining: 4, want: 5 * time.Second},
			{name: "floor applies", remaining: 20, want: minDialShare},
			{name: "last attempt keeps everything", remaining: 1, want: 20 * time.Second},
		}
		for _, tt := range tests {
			ctx, cancel := attemptContext(parent, tt.remaining)
			deadline, ok := ctx.Deadline()
			cancel()
			if !ok {
				t.Errorf("%s: attempt context has no deadline", tt.name)
				continue
			}
			if got := time.Until(deadline); got != tt.want {
				t.Errorf("%s: deadline in %v, want %v", tt.name, got, tt.want)
			}
		}

		// With less than the floor left, the attempt keeps whatever remains.
		short, cancelShort := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancelShort()
		ctx, cancelAttempt := attemptContext(short, 3)
		deadline, ok := ctx.Deadline()
		cancelAttempt()
		if !ok {
			t.Fatal("short attempt context has no deadline")
		}
		if got := time.Until(deadline); got != 500*time.Millisecond {
			t.Fatalf("short deadline in %v, want 500ms", got)
		}

		// Without a parent deadline nothing is added.
		ctx, cancelFree := attemptContext(t.Context(), 3)
		_, ok = ctx.Deadline()
		cancelFree()
		if ok {
			t.Fatal("attempt context without parent deadline gained one")
		}
	})
}
