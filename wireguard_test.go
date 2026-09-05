package caddywireguard

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	M "github.com/sagernet/sing/common/metadata"
)

func TestDecodeKeyAcceptsBase64AndHex(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	wantHex := hex.EncodeToString(raw)

	fromBase64, err := decodeKey(base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatalf("decodeKey(base64) error = %v", err)
	}
	if fromBase64 != wantHex {
		t.Fatalf("decodeKey(base64) = %s, want %s", fromBase64, wantHex)
	}

	fromHex, err := decodeKey(wantHex)
	if err != nil {
		t.Fatalf("decodeKey(hex) error = %v", err)
	}
	if fromHex != wantHex {
		t.Fatalf("decodeKey(hex) = %s, want %s", fromHex, wantHex)
	}

	if _, err := decodeKey("not-a-key"); err == nil {
		t.Fatal("decodeKey(invalid) error = nil, want error")
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	dispenser := caddyfile.NewTestDispenser(`
	wireguard {
		private_key aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMDA=
		peer_public_key d29ybGQtd29ybGQtd29ybGQtd29ybGQtd29ybGQtMDA=
		endpoint home.example.com:51820
		address 10.7.0.2/32
		allowed_ips 0.0.0.0/0 ::/0
		dns 1.1.1.1
		mtu 1400
		persistent_keepalive 25
		log_level verbose
	}
	`)

	var outbound Outbound
	if err := outbound.UnmarshalCaddyfile(dispenser); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}

	if outbound.Endpoint != "home.example.com:51820" {
		t.Fatalf("Endpoint = %q", outbound.Endpoint)
	}
	if strings.Join(outbound.Addresses, ",") != "10.7.0.2/32" {
		t.Fatalf("Addresses = %v", outbound.Addresses)
	}
	if strings.Join(outbound.AllowedIPs, ",") != "0.0.0.0/0,::/0" {
		t.Fatalf("AllowedIPs = %v", outbound.AllowedIPs)
	}
	if strings.Join(outbound.DNS, ",") != "1.1.1.1" {
		t.Fatalf("DNS = %v", outbound.DNS)
	}
	if outbound.MTU != 1400 {
		t.Fatalf("MTU = %d, want 1400", outbound.MTU)
	}
	if outbound.PersistentKeepalive != 25 {
		t.Fatalf("PersistentKeepalive = %d, want 25", outbound.PersistentKeepalive)
	}
	if outbound.LogLevel != "verbose" {
		t.Fatalf("LogLevel = %q, want verbose", outbound.LogLevel)
	}
}

func TestUnmarshalCaddyfileRejectsUnknownOption(t *testing.T) {
	dispenser := caddyfile.NewTestDispenser(`
	wireguard {
		bogus value
	}
	`)
	var outbound Outbound
	if err := outbound.UnmarshalCaddyfile(dispenser); err == nil {
		t.Fatal("UnmarshalCaddyfile() error = nil, want error for unknown option")
	}
}

func TestUnmarshalCaddyfileTunnelReference(t *testing.T) {
	dispenser := caddyfile.NewTestDispenser(`
	wireguard {
		tunnel home
	}
	`)
	var outbound Outbound
	if err := outbound.UnmarshalCaddyfile(dispenser); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}
	if outbound.TunnelName != "home" {
		t.Fatalf("TunnelName = %q, want home", outbound.TunnelName)
	}

	for name, input := range map[string]string{
		"no arg":   "wireguard {\n\ttunnel\n}",
		"two args": "wireguard {\n\ttunnel a b\n}",
	} {
		var o Outbound
		if err := o.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
			t.Errorf("UnmarshalCaddyfile(tunnel %s) error = nil, want error", name)
		}
	}
}

func TestUnmarshalCaddyfileAllowPrivateTargets(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    bool
		wantErr bool
	}{
		{name: "bare", input: "wireguard {\n\ttunnel home\n\tallow_private_targets\n}", want: true},
		{name: "explicit true", input: "wireguard {\n\tallow_private_targets true\n}", want: true},
		{name: "explicit false", input: "wireguard {\n\tallow_private_targets false\n}", want: false},
		{name: "not a bool", input: "wireguard {\n\tallow_private_targets maybe\n}", wantErr: true},
		{name: "two args", input: "wireguard {\n\tallow_private_targets true false\n}", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var o Outbound
			err := o.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
			if (err != nil) != tt.wantErr {
				t.Fatalf("UnmarshalCaddyfile() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && o.AllowPrivateTargets != tt.want {
				t.Fatalf("AllowPrivateTargets = %v, want %v", o.AllowPrivateTargets, tt.want)
			}
		})
	}
}

// TestOutboundProvisionRejectsTunnelWithInlineOptions asserts the AC4 mutual
// exclusion: a named-tunnel reference combined with any inline tunnel option
// is a configuration error, caught before any app lookup or device build.
func TestOutboundProvisionRejectsTunnelWithInlineOptions(t *testing.T) {
	cases := map[string]TunnelConfig{
		"private_key": {PrivateKey: "pk"},
		"mtu":         {MTU: 1400},
	}
	for name, cfg := range cases {
		o := &Outbound{TunnelConfig: cfg, TunnelName: "home"}
		err := o.Provision(testCaddyContext(t))
		if err == nil {
			_ = o.Cleanup()
			t.Fatalf("%s: Provision() error = nil, want mutual exclusion error", name)
		}
		if !strings.Contains(err.Error(), "cannot be combined with inline tunnel options") {
			t.Fatalf("%s: Provision() error = %v", name, err)
		}
	}
}

// TestOutboundProvisionAppNotConfigured asserts the precise AC4 error when a
// tunnel is referenced but no wireguard app exists in the config.
func TestOutboundProvisionAppNotConfigured(t *testing.T) {
	o := &Outbound{TunnelName: "home"}
	err := o.Provision(testCaddyContext(t))
	if err == nil {
		t.Fatal("Provision() error = nil, want app-not-configured error")
	}
	if !strings.Contains(err.Error(), "wireguard app is not configured") {
		t.Fatalf("Provision() error = %v, want app-not-configured message", err)
	}
}

// TestOutboundInlineProvisionOwnsTunnel pins the inline path: the outbound
// builds its own tunnel, owns it, and Cleanup closes it.
func TestOutboundInlineProvisionOwnsTunnel(t *testing.T) {
	o := &Outbound{TunnelConfig: *testTunnelConfig(t)}
	if err := o.Provision(testCaddyContext(t)); err != nil {
		t.Fatalf("Provision() error = %v", err)
	}
	o.mu.RLock()
	owned := o.owned
	o.mu.RUnlock()
	if !owned {
		_ = o.Cleanup()
		t.Fatal("owned = false after inline Provision, want true")
	}
	if err := o.Cleanup(); err != nil {
		t.Fatalf("Cleanup() error = %v", err)
	}
}

// TestOutboundTunnelReferenceBorrowsAppTunnel provisions an outbound against
// a real running config: the reference path must hand out the very *Tunnel
// the app owns (AC2 sharing), reject unknown names (AC4), and Cleanup must
// leave the borrowed tunnel running.
func TestOutboundTunnelReferenceBorrowsAppTunnel(t *testing.T) {
	cfgJSON := fmt.Sprintf(`{
		"admin": {"disabled": true, "config": {"persist": false}},
		"apps": {
			"wireguard": {
				"tunnels": {
					"home": {
						"private_key": %q,
						"peer_public_key": %q,
						"endpoint": "127.0.0.1:51820",
						"addresses": ["10.7.0.2/32"],
						"log_level": "silent"
					}
				}
			}
		}
	}`, testKey(t), testKey(t))
	if err := caddy.Load([]byte(cfgJSON), true); err != nil {
		t.Fatalf("caddy.Load() error = %v", err)
	}
	defer func() {
		if err := caddy.Stop(); err != nil {
			t.Errorf("caddy.Stop() error = %v", err)
		}
	}()
	ctx := caddy.ActiveContext()

	appIface, err := ctx.AppIfConfigured("wireguard")
	if err != nil {
		t.Fatalf("AppIfConfigured() error = %v", err)
	}
	app := appIface.(*App)
	appTunnel, err := app.Tunnel("home")
	if err != nil {
		t.Fatalf("Tunnel(home) error = %v", err)
	}

	o := &Outbound{TunnelName: "home"}
	if err := o.Provision(ctx); err != nil {
		t.Fatalf("Provision(home) error = %v", err)
	}
	o.mu.RLock()
	borrowed := o.tunnel
	o.mu.RUnlock()
	if borrowed != appTunnel {
		t.Fatalf("outbound borrowed tunnel %p, want the app's %p", borrowed, appTunnel)
	}

	unknown := &Outbound{TunnelName: "nope"}
	if err := unknown.Provision(ctx); err == nil || !strings.Contains(err.Error(), `unknown wireguard tunnel "nope"`) {
		t.Fatalf("Provision(nope) error = %v, want unknown tunnel error", err)
	}

	// Cleanup must not close the borrowed tunnel: the app owns it.
	if err := o.Cleanup(); err != nil {
		t.Fatalf("Cleanup() error = %v", err)
	}
	if _, err := o.DialContext(t.Context(), M.ParseSocksaddr("10.7.0.1:80")); !errors.Is(err, errNotProvisioned) {
		t.Fatalf("DialContext() after Cleanup error = %v, want %v", err, errNotProvisioned)
	}
	if _, err := o.OpenPacket(t.Context()); !errors.Is(err, errNotProvisioned) {
		t.Fatalf("OpenPacket() after Cleanup error = %v, want %v", err, errNotProvisioned)
	}
	again, err := app.Tunnel("home")
	if err != nil {
		t.Fatalf("Tunnel(home) after outbound Cleanup error = %v", err)
	}
	if again != appTunnel {
		t.Fatalf("Tunnel(home) after Cleanup = %p, want the original %p", again, appTunnel)
	}
	// The tunnel must still be alive: binding a UDP socket on its netstack
	// only works while the tunnel's NIC exists (i.e. it was not closed).
	pc, err := appTunnel.ListenPacket(t.Context(), "udp", "")
	if err != nil {
		t.Fatalf("ListenPacket() on app tunnel after outbound Cleanup error = %v (tunnel closed?)", err)
	}
	_ = pc.Close()
}

func TestUAPIConfig(t *testing.T) {
	endpoint := netip.MustParseAddrPort("203.0.113.10:51820")
	got := uapiConfig("aa", "bb", "cc", endpoint, 25, []string{"0.0.0.0/0", "::/0"})

	wants := []string{
		"private_key=aa",
		"public_key=bb",
		"preshared_key=cc",
		"endpoint=203.0.113.10:51820",
		"persistent_keepalive_interval=25",
		"allowed_ip=0.0.0.0/0",
		"allowed_ip=::/0",
	}
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Fatalf("uapiConfig() missing %q in:\n%s", want, got)
		}
	}

	// Without a preshared key the line must be absent.
	got = uapiConfig("aa", "bb", "", endpoint, 0, []string{"0.0.0.0/0"})
	if strings.Contains(got, "preshared_key=") {
		t.Fatalf("uapiConfig() unexpectedly contains preshared_key:\n%s", got)
	}
	if strings.Contains(got, "persistent_keepalive_interval=") {
		t.Fatalf("uapiConfig() unexpectedly contains keepalive:\n%s", got)
	}
}

// TestOutboundJSONMarshalIsFlat pins the JSON config surface of Outbound: the
// anonymous TunnelConfig embedding must serialize byte-for-byte identically to
// the pre-refactor flat struct — same keys, same order, no nested object.
func TestOutboundJSONMarshalIsFlat(t *testing.T) {
	outbound := Outbound{
		TunnelConfig: TunnelConfig{
			PrivateKey:          "pk",
			PeerPublicKey:       "ppk",
			PresharedKey:        "psk",
			Endpoint:            "home.example.com:51820",
			Addresses:           []string{"10.7.0.2/32", "fd00::2"},
			AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
			DNS:                 []string{"1.1.1.1"},
			MTU:                 1400,
			PersistentKeepalive: 25,
			LogLevel:            "verbose",
		},
	}

	got, err := json.Marshal(&outbound)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	want := `{"private_key":"pk","peer_public_key":"ppk","preshared_key":"psk",` +
		`"endpoint":"home.example.com:51820","addresses":["10.7.0.2/32","fd00::2"],` +
		`"allowed_ips":["0.0.0.0/0","::/0"],"dns":["1.1.1.1"],"mtu":1400,` +
		`"persistent_keepalive":25,"log_level":"verbose"}`
	if string(got) != want {
		t.Fatalf("json.Marshal() =\n%s\nwant\n%s", got, want)
	}

	// No top-level value may be a nested object (the embedding must flatten).
	var top map[string]json.RawMessage
	if err := json.Unmarshal(got, &top); err != nil {
		t.Fatalf("json.Unmarshal(top-level) error = %v", err)
	}
	wantKeys := []string{
		"private_key", "peer_public_key", "preshared_key", "endpoint",
		"addresses", "allowed_ips", "dns", "mtu", "persistent_keepalive",
		"log_level",
	}
	if len(top) != len(wantKeys) {
		t.Fatalf("top-level key count = %d, want %d (%v)", len(top), len(wantKeys), top)
	}
	for _, key := range wantKeys {
		raw, ok := top[key]
		if !ok {
			t.Fatalf("top-level key %q missing", key)
		}
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			t.Fatalf("top-level key %q holds a nested object: %s", key, raw)
		}
	}

	// All fields are omitempty: a zero Outbound must marshal to {}.
	empty, err := json.Marshal(&Outbound{})
	if err != nil {
		t.Fatalf("json.Marshal(zero) error = %v", err)
	}
	if string(empty) != "{}" {
		t.Fatalf("json.Marshal(zero) = %s, want {}", empty)
	}

	// Flat JSON must round-trip into the promoted fields.
	var decoded Outbound
	if err := json.Unmarshal([]byte(want), &decoded); err != nil {
		t.Fatalf("json.Unmarshal(flat) error = %v", err)
	}
	if decoded.PrivateKey != "pk" || decoded.Endpoint != "home.example.com:51820" ||
		decoded.MTU != 1400 || decoded.PersistentKeepalive != 25 ||
		strings.Join(decoded.Addresses, ",") != "10.7.0.2/32,fd00::2" {
		t.Fatalf("json.Unmarshal(flat) decoded = %+v", decoded.TunnelConfig)
	}

	// The named-tunnel reference is omitempty — absent from all of the above,
	// keeping inline configs byte-identical — and surfaces as a top-level
	// "tunnel" key when set.
	withRef, err := json.Marshal(&Outbound{TunnelName: "home"})
	if err != nil {
		t.Fatalf("json.Marshal(tunnel ref) error = %v", err)
	}
	if string(withRef) != `{"tunnel":"home"}` {
		t.Fatalf(`json.Marshal(tunnel ref) = %s, want {"tunnel":"home"}`, withRef)
	}

	// allow_private_targets is omitempty as well and lands as a top-level key.
	withPolicy, err := json.Marshal(&Outbound{TunnelName: "home", AllowPrivateTargets: true})
	if err != nil {
		t.Fatalf("json.Marshal(policy) error = %v", err)
	}
	if string(withPolicy) != `{"tunnel":"home","allow_private_targets":true}` {
		t.Fatalf(`json.Marshal(policy) = %s, want {"tunnel":"home","allow_private_targets":true}`, withPolicy)
	}
}

func TestParseAddresses(t *testing.T) {
	addrs, err := parseAddresses([]string{"10.7.0.2/32", "fd00::2", " "})
	if err != nil {
		t.Fatalf("parseAddresses() error = %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("parseAddresses() len = %d, want 2", len(addrs))
	}
	if addrs[0] != netip.MustParseAddr("10.7.0.2") {
		t.Fatalf("addrs[0] = %v, want 10.7.0.2", addrs[0])
	}
}

func TestEffectiveDNS(t *testing.T) {
	tests := []struct {
		name       string
		configured []string
		want       []netip.Addr
		wantErr    bool
	}{
		{
			name:       "unset falls back to public defaults",
			configured: nil,
			want:       []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")},
		},
		{
			name:       "blank-only falls back to defaults",
			configured: []string{" "},
			want:       []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")},
		},
		{
			name:       "configured resolvers win",
			configured: []string{"9.9.9.9", "fd00::1"},
			want:       []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("fd00::1")},
		},
		{
			name:       "invalid resolver errors",
			configured: []string{"not-an-ip"},
			wantErr:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := effectiveDNS(tt.configured)
			if (err != nil) != tt.wantErr {
				t.Fatalf("effectiveDNS() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("effectiveDNS() = %v, want %v", got, tt.want)
			}
		})
	}
}

// The default DNS slice must not be aliased: mutating one caller's result must
// not corrupt the package default for the next tunnel.
func TestEffectiveDNSDefaultIsNotAliased(t *testing.T) {
	first, err := effectiveDNS(nil)
	if err != nil {
		t.Fatalf("effectiveDNS() error = %v", err)
	}
	first[0] = netip.MustParseAddr("127.0.0.1")
	second, err := effectiveDNS(nil)
	if err != nil {
		t.Fatalf("effectiveDNS() error = %v", err)
	}
	if second[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("default DNS was mutated through a prior result: got %v", second[0])
	}
}
