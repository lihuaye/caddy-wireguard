package caddywireguard

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

// testKey returns a random 32-byte base64 key. The device accepts any 32-byte
// value and device.Up does not require a reachable peer, so random keys are
// enough for provisioning tests.
func testKey(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// testTunnelConfig returns a config that provisions successfully without any
// reachable peer (IP-literal endpoint, no DNS resolution needed).
func testTunnelConfig(t *testing.T) *TunnelConfig {
	t.Helper()
	return &TunnelConfig{
		PrivateKey:    testKey(t),
		PeerPublicKey: testKey(t),
		Endpoint:      "127.0.0.1:51820",
		Addresses:     []string{"10.7.0.2/32"},
		LogLevel:      "silent",
	}
}

// testCaddyContext returns a bare context, enough for provisioning paths that
// need only a logger and a context.Context (no config lookup).
func testCaddyContext() caddy.Context {
	return caddy.Context{Context: context.Background()}
}

func TestParseGlobalWireguard(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
	wireguard {
		tunnel home {
			private_key aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMDA=
			peer_public_key d29ybGQtd29ybGQtd29ybGQtd29ybGQtd29ybGQtMDA=
			endpoint home.example.com:51820
			address 10.7.0.2/32
			persistent_keepalive 25
		}
		tunnel office {
			private_key aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMDA=
			peer_public_key d29ybGQtd29ybGQtd29ybGQtd29ybGQtd29ybGQtMDA=
			endpoint office.example.com:51820
			address 10.8.0.2/32 fd00::2
			mtu 1400
		}
	}
	`)

	val, err := parseGlobalWireguard(d, nil)
	if err != nil {
		t.Fatalf("parseGlobalWireguard() error = %v", err)
	}
	app, ok := val.(httpcaddyfile.App)
	if !ok {
		t.Fatalf("parseGlobalWireguard() returned %T, want httpcaddyfile.App", val)
	}
	if app.Name != "wireguard" {
		t.Fatalf("App.Name = %q, want wireguard", app.Name)
	}

	var decoded App
	if err := json.Unmarshal(app.Value, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(App.Value) error = %v", err)
	}
	if len(decoded.Tunnels) != 2 {
		t.Fatalf("len(Tunnels) = %d, want 2", len(decoded.Tunnels))
	}
	home := decoded.Tunnels["home"]
	if home == nil || home.Endpoint != "home.example.com:51820" || home.PersistentKeepalive != 25 {
		t.Fatalf("Tunnels[home] = %+v", home)
	}
	office := decoded.Tunnels["office"]
	if office == nil || office.MTU != 1400 || strings.Join(office.Addresses, ",") != "10.8.0.2/32,fd00::2" {
		t.Fatalf("Tunnels[office] = %+v", office)
	}
}

func TestParseGlobalWireguardDuplicateTunnelName(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
	wireguard {
		tunnel home {
			endpoint a.example.com:51820
		}
		tunnel home {
			endpoint b.example.com:51820
		}
	}
	`)
	_, err := parseGlobalWireguard(d, nil)
	if err == nil {
		t.Fatal("parseGlobalWireguard() error = nil, want duplicate tunnel name error")
	}
	if !strings.Contains(err.Error(), "defined more than once") {
		t.Fatalf("error = %v, want mention of duplicate definition", err)
	}
}

func TestParseGlobalWireguardEmptyTunnelName(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
	wireguard {
		tunnel "" {
			endpoint a.example.com:51820
		}
	}
	`)
	if _, err := parseGlobalWireguard(d, nil); err == nil {
		t.Fatal("parseGlobalWireguard() error = nil, want empty tunnel name error")
	}
}

func TestParseGlobalWireguardUnknownOption(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
	wireguard {
		tunnel home {
			bogus value
		}
	}
	`)
	_, err := parseGlobalWireguard(d, nil)
	if err == nil {
		t.Fatal("parseGlobalWireguard() error = nil, want unknown tunnel option error")
	}
	if !strings.Contains(err.Error(), "unrecognized wireguard tunnel option") {
		t.Fatalf("error = %v, want unrecognized tunnel option", err)
	}

	d = caddyfile.NewTestDispenser(`
	wireguard {
		bogus
	}
	`)
	_, err = parseGlobalWireguard(d, nil)
	if err == nil {
		t.Fatal("parseGlobalWireguard() error = nil, want unknown option error")
	}
	if !strings.Contains(err.Error(), "unrecognized wireguard option") {
		t.Fatalf("error = %v, want unrecognized option", err)
	}
}

func TestParseGlobalWireguardRejectsSecondBlock(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
	wireguard {
	}
	`)
	_, err := parseGlobalWireguard(d, httpcaddyfile.App{Name: "wireguard"})
	if err == nil {
		t.Fatal("parseGlobalWireguard(existingVal) error = nil, want duplicate global option error")
	}
	if !strings.Contains(err.Error(), "defined more than once") {
		t.Fatalf("error = %v, want mention of duplicate global option", err)
	}
}

func TestAppProvisionNilTunnels(t *testing.T) {
	app := new(App)
	if err := app.Provision(testCaddyContext()); err != nil {
		t.Fatalf("Provision(nil tunnels) error = %v", err)
	}
	if _, err := app.Tunnel("home"); err == nil {
		t.Fatal("Tunnel(home) error = nil, want unknown tunnel error")
	}
	if err := app.Cleanup(); err != nil {
		t.Fatalf("Cleanup() error = %v", err)
	}
}

// TestAppTunnelSharing asserts AC2: every lookup of the same name returns the
// same *Tunnel pointer, i.e. all referrers share one device.
func TestAppTunnelSharing(t *testing.T) {
	app := &App{Tunnels: map[string]*TunnelConfig{"home": testTunnelConfig(t)}}
	if err := app.Provision(testCaddyContext()); err != nil {
		t.Fatalf("Provision() error = %v", err)
	}
	t.Cleanup(func() { _ = app.Cleanup() })

	first, err := app.Tunnel("home")
	if err != nil {
		t.Fatalf("Tunnel(home) error = %v", err)
	}
	if first == nil {
		t.Fatal("Tunnel(home) = nil")
	}
	second, err := app.Tunnel("home")
	if err != nil {
		t.Fatalf("Tunnel(home) second lookup error = %v", err)
	}
	if first != second {
		t.Fatalf("Tunnel(home) returned different pointers: %p != %p", first, second)
	}

	_, err = app.Tunnel("nope")
	if err == nil {
		t.Fatal("Tunnel(nope) error = nil, want unknown tunnel error")
	}
	if !strings.Contains(err.Error(), `"nope"`) || !strings.Contains(err.Error(), "home") {
		t.Fatalf("Tunnel(nope) error = %v, want it to name the unknown and the defined tunnels", err)
	}
}

// TestAppPartialProvisionCleanup asserts that a mid-Provision failure leaves
// the app in a state Cleanup can reclaim: earlier tunnels are built (sorted
// order) and Cleanup is idempotent.
func TestAppPartialProvisionCleanup(t *testing.T) {
	bad := testTunnelConfig(t)
	bad.PrivateKey = "not-a-key"
	app := &App{Tunnels: map[string]*TunnelConfig{
		"a-good": testTunnelConfig(t),
		"b-bad":  bad,
	}}

	err := app.Provision(testCaddyContext())
	if err == nil {
		_ = app.Cleanup()
		t.Fatal("Provision() error = nil, want failure on the bad tunnel")
	}
	if !strings.Contains(err.Error(), `tunnel "b-bad"`) {
		t.Fatalf("Provision() error = %v, want it to name tunnel b-bad", err)
	}
	// The good tunnel was built before the failure and must be visible so
	// Cleanup can reclaim it.
	if _, lookupErr := app.Tunnel("a-good"); lookupErr != nil {
		t.Fatalf("Tunnel(a-good) after partial failure error = %v", lookupErr)
	}
	if cleanupErr := app.Cleanup(); cleanupErr != nil {
		t.Fatalf("Cleanup() after partial failure error = %v", cleanupErr)
	}
	if cleanupErr := app.Cleanup(); cleanupErr != nil {
		t.Fatalf("second Cleanup() error = %v (must be idempotent)", cleanupErr)
	}
	if _, lookupErr := app.Tunnel("a-good"); lookupErr == nil {
		t.Fatal("Tunnel(a-good) after Cleanup error = nil, want unknown tunnel error")
	}
}

func TestAppProvisionRejectsBadTunnelEntries(t *testing.T) {
	app := &App{Tunnels: map[string]*TunnelConfig{"": testTunnelConfig(t)}}
	err := app.Provision(testCaddyContext())
	if err == nil {
		_ = app.Cleanup()
		t.Fatal("Provision(empty name) error = nil, want error")
	}
	if !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("Provision(empty name) error = %v", err)
	}

	app = &App{Tunnels: map[string]*TunnelConfig{"home": nil}}
	err = app.Provision(testCaddyContext())
	if err == nil {
		_ = app.Cleanup()
		t.Fatal("Provision(nil config) error = nil, want error")
	}
	if !strings.Contains(err.Error(), "must not be null") {
		t.Fatalf("Provision(nil config) error = %v", err)
	}
}
