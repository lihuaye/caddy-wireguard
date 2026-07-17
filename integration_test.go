package caddywireguard

// End-to-end integration tests (AC1) and Caddyfile adaptation smoke tests
// (AC8).
//
// The integration test wires two userspace WireGuard peers together over
// localhost UDP — no TUN device, kernel module, or root required:
//
//	peer A (client, this plugin)          peer B (server, raw wireguard-go)
//	caddy.Load: apps.wireguard "itest" ── UDP 127.0.0.1:<port> ── netstack
//	Transport / Outbound reference           HTTP :80 / HTTPS :443 servers
//
// Peer B is built with the raw wireguard-go API because TunnelConfig has no
// listen_port (it is a client-side config surface); the port is bound by the
// OS and read back through IpcGet, so there is no probe-then-rebind race.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	// Addresses inside the tunnel: B is the "home" server, A the Caddy client.
	peerBAddr = "10.7.0.1"
	peerAAddr = "10.7.0.2"

	tunnelHTTPBody  = "hello from inside the tunnel"
	tunnelHTTPSBody = "hello from inside the tunnel over TLS"

	// integrationTimeout bounds each network step. The WireGuard handshake is
	// lazy (triggered by the first dial) and retries every 5s on loss, so this
	// leaves room for a couple of retries without ever hanging the test.
	integrationTimeout = 15 * time.Second
)

// genKeyPair returns a Curve25519 key pair as base64, the same encoding `wg
// genkey`/`wg pubkey` emit. Unlike testKey (random bytes for provisioning-only
// tests), these are real key pairs: the two peers must complete an actual
// Noise handshake.
func genKeyPair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	// Clamp per RFC 7748 (X25519 clamps internally too; clamping here keeps
	// the encoded private key canonical, matching what wg genkey produces).
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("curve25519.X25519() error = %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub)
}

// startServerPeer brings up peer B with the raw wireguard-go API: a netstack
// device listening on an OS-assigned localhost UDP port, with peer A allowed.
// It returns the netstack (to run in-tunnel servers on) and the UDP port peer
// A must use as its endpoint.
func startServerPeer(t *testing.T, privKeyB64, clientPubKeyB64 string) (*netstack.Net, int) {
	t.Helper()

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(peerBAddr)}, nil, 1420)
	if err != nil {
		t.Fatalf("netstack.CreateNetTUN() error = %v", err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "itest-b "))

	privHex, err := decodeKey(privKeyB64)
	if err != nil {
		t.Fatalf("decodeKey(server private key) error = %v", err)
	}
	clientPubHex, err := decodeKey(clientPubKeyB64)
	if err != nil {
		t.Fatalf("decodeKey(client public key) error = %v", err)
	}
	// No listen_port: the bind opens on port 0 at Up and the OS assigns one,
	// which IpcGet then reports — race-free port allocation. No endpoint for
	// the peer either: B learns A's address from A's handshake initiation.
	uapi := fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\n", privHex, clientPubHex, peerAAddr)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		t.Fatalf("IpcSet() error = %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		t.Fatalf("device.Up() error = %v", err)
	}
	t.Cleanup(dev.Close)

	return tnet, devListenPort(t, dev)
}

// devListenPort reads the actual UDP listen port back from the device.
func devListenPort(t *testing.T, dev *device.Device) int {
	t.Helper()
	cfg, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet() error = %v", err)
	}
	for _, line := range strings.Split(cfg, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.Atoi(value)
			if err != nil {
				t.Fatalf("parsing listen_port %q: %v", value, err)
			}
			return port
		}
	}
	t.Fatal("device did not report a listen_port after Up")
	return 0
}

// startTunnelHTTPServer serves HTTP inside peer B's netstack on addr. With a
// non-nil cert it serves TLS and the handler rejects any request that did not
// arrive over a completed TLS handshake, so a body match on the client side
// also proves the server saw the handshake.
func startTunnelHTTPServer(t *testing.T, tnet *netstack.Net, addr netip.AddrPort, cert *tls.Certificate, body string) {
	t.Helper()
	tcpListener, err := tnet.ListenTCPAddrPort(addr)
	if err != nil {
		t.Fatalf("netstack ListenTCPAddrPort(%s) error = %v", addr, err)
	}
	var listener net.Listener = tcpListener
	if cert != nil {
		listener = tls.NewListener(tcpListener, &tls.Config{Certificates: []tls.Certificate{*cert}})
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cert != nil && r.TLS == nil {
				http.Error(w, "expected a TLS handshake", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, body)
		}),
		ReadHeaderTimeout: integrationTimeout,
	}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// selfSignedCert generates a throwaway server certificate for peer B's HTTPS
// listener. The client uses tls_insecure_skip_verify, so only a completed
// handshake matters, not the chain.
func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: peerBAddr},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP(peerBAddr)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// roundTripBody performs a GET through the round tripper with a bounded
// context and returns the body and response.
func roundTripBody(t *testing.T, rt http.RoundTripper, rawURL string) (string, *http.Response) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext(%s) error = %v", rawURL, err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(%s) error = %v", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading body of %s: %v", rawURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d, body = %q", rawURL, resp.StatusCode, body)
	}
	return string(body), resp
}

// TestIntegrationWireGuardEndToEnd is AC1: two userspace WireGuard peers over
// localhost UDP, with HTTP servers inside peer B's netstack, exercised through
// the real caddy.Load → wireguard app → Transport/Outbound path. All three
// subtests share one server peer and one loaded config, so they also exercise
// tunnel sharing on the client side.
func TestIntegrationWireGuardEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping two-peer netstack integration test in -short mode")
	}

	aPriv, aPub := genKeyPair(t)
	bPriv, bPub := genKeyPair(t)

	// Peer B: raw wireguard-go device + in-tunnel HTTP and HTTPS servers.
	bNet, bPort := startServerPeer(t, bPriv, aPub)
	cert := selfSignedCert(t)
	startTunnelHTTPServer(t, bNet, netip.AddrPortFrom(netip.MustParseAddr(peerBAddr), 80), nil, tunnelHTTPBody)
	startTunnelHTTPServer(t, bNet, netip.AddrPortFrom(netip.MustParseAddr(peerBAddr), 443), &cert, tunnelHTTPSBody)

	// Peer A: a real caddy config defining the named tunnel "itest".
	cfgJSON := fmt.Sprintf(`{
		"admin": {"disabled": true, "config": {"persist": false}},
		"apps": {
			"wireguard": {
				"tunnels": {
					"itest": {
						"private_key": %q,
						"peer_public_key": %q,
						"endpoint": "127.0.0.1:%d",
						"addresses": ["%s/32"],
						"allowed_ips": ["10.7.0.0/24"],
						"log_level": "silent"
					}
				}
			}
		}
	}`, aPriv, bPub, bPort, peerAAddr)
	if err := caddy.Load([]byte(cfgJSON), true); err != nil {
		t.Fatalf("caddy.Load() error = %v", err)
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Errorf("caddy.Stop() error = %v", err)
		}
	})
	ctx := caddy.ActiveContext()

	appIface, err := ctx.AppIfConfigured("wireguard")
	if err != nil {
		t.Fatalf("AppIfConfigured(wireguard) error = %v", err)
	}
	appTunnel, err := appIface.(*App).Tunnel("itest")
	if err != nil {
		t.Fatalf("Tunnel(itest) error = %v", err)
	}

	t.Run("http transport", func(t *testing.T) {
		tr := &Transport{TunnelName: "itest"}
		if err := tr.Provision(ctx); err != nil {
			t.Fatalf("Transport.Provision() error = %v", err)
		}
		defer func() { _ = tr.Cleanup() }()

		body, resp := roundTripBody(t, tr, "http://"+peerBAddr+"/")
		if body != tunnelHTTPBody {
			t.Fatalf("body = %q, want %q", body, tunnelHTTPBody)
		}
		if resp.TLS != nil {
			t.Fatal("resp.TLS != nil for the plain-HTTP upstream")
		}
	})

	t.Run("https transport", func(t *testing.T) {
		tr := &Transport{
			TunnelName: "itest",
			TLS:        &reverseproxy.TLSConfig{InsecureSkipVerify: true},
		}
		if err := tr.Provision(ctx); err != nil {
			t.Fatalf("Transport.Provision() error = %v", err)
		}
		defer func() { _ = tr.Cleanup() }()

		// The in-tunnel server only returns this body to requests that
		// arrived over a completed TLS handshake (r.TLS != nil).
		body, resp := roundTripBody(t, tr, "https://"+peerBAddr+"/")
		if body != tunnelHTTPSBody {
			t.Fatalf("body = %q, want %q", body, tunnelHTTPSBody)
		}
		if resp.TLS == nil {
			t.Fatal("resp.TLS = nil, want a TLS connection state on the client side")
		}
	})

	t.Run("outbound tunnel reference", func(t *testing.T) {
		o := &Outbound{TunnelName: "itest"}
		if err := o.Provision(ctx); err != nil {
			t.Fatalf("Outbound.Provision() error = %v", err)
		}
		defer func() { _ = o.Cleanup() }()

		// The outbound must dial through the very tunnel the app owns (AC2
		// sharing across module kinds), not a second device.
		o.mu.RLock()
		borrowed := o.tunnel
		o.mu.RUnlock()
		if borrowed != appTunnel {
			t.Fatalf("outbound tunnel = %p, want the app's %p", borrowed, appTunnel)
		}

		dialCtx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		// A literal target resolves through the tunnel without a DNS round-trip
		// and must come back as the same address, filtered by family.
		addrs, err := o.LookupNetIP(dialCtx, "ip", peerBAddr)
		if err != nil {
			t.Fatalf("Outbound.LookupNetIP() error = %v", err)
		}
		want := netip.MustParseAddr(peerBAddr)
		if len(addrs) != 1 || addrs[0] != want {
			t.Fatalf("LookupNetIP(%q) = %v, want [%v]", peerBAddr, addrs, want)
		}
		if v6, err := o.LookupNetIP(dialCtx, "ip6", peerBAddr); err == nil {
			t.Fatalf("LookupNetIP(ip6) on IPv4 literal = %v, want no-suitable-address error", v6)
		}

		tcpConn, err := o.DialContext(dialCtx, "tcp", net.JoinHostPort(peerBAddr, "80"))
		if err != nil {
			t.Fatalf("Outbound.DialContext() error = %v", err)
		}
		defer tcpConn.Close()
		if err := tcpConn.SetDeadline(time.Now().Add(integrationTimeout)); err != nil {
			t.Fatalf("SetDeadline() error = %v", err)
		}

		req, err := http.NewRequest(http.MethodGet, "http://"+peerBAddr+"/", nil)
		if err != nil {
			t.Fatalf("http.NewRequest() error = %v", err)
		}
		if err := req.Write(tcpConn); err != nil {
			t.Fatalf("writing request over tunnel conn: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tcpConn), req)
		if err != nil {
			t.Fatalf("http.ReadResponse() error = %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("reading body: %v", err)
		}
		if string(body) != tunnelHTTPBody {
			t.Fatalf("body = %q, want %q", body, tunnelHTTPBody)
		}
	})
}

// findWireguardTransports walks decoded config JSON and collects every object
// with "protocol": "wireguard", wherever the adapter nested it in the routes.
func findWireguardTransports(v any) []map[string]any {
	var out []map[string]any
	switch val := v.(type) {
	case map[string]any:
		if val["protocol"] == "wireguard" {
			out = append(out, val)
		}
		for _, child := range val {
			out = append(out, findWireguardTransports(child)...)
		}
	case []any:
		for _, child := range val {
			out = append(out, findWireguardTransports(child)...)
		}
	}
	return out
}

// adaptWireguardCaddyfile adapts a full Caddyfile (global wireguard block + a
// site proxying to an https upstream through the wireguard transport) and
// returns the single wireguard transport object from the resulting JSON.
func adaptWireguardCaddyfile(t *testing.T, transportBody string) map[string]any {
	t.Helper()
	adapter := caddyconfig.GetAdapter("caddyfile")
	if adapter == nil {
		t.Fatal(`caddyconfig.GetAdapter("caddyfile") = nil`)
	}

	input := fmt.Sprintf(`{
	wireguard {
		tunnel home {
			private_key aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMDA=
			peer_public_key d29ybGQtd29ybGQtd29ybGQtd29ybGQtd29ybGQtMDA=
			endpoint home.example.com:51820
			address 10.7.0.2/32
		}
	}
}

http://internal.example.com {
	reverse_proxy https://10.7.0.1 {
		transport wireguard {
%s
		}
	}
}
`, transportBody)

	adapted, warnings, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatalf("Adapt() error = %v (warnings: %v)", err, warnings)
	}

	var cfg map[string]any
	if err := json.Unmarshal(adapted, &cfg); err != nil {
		t.Fatalf("json.Unmarshal(adapted config) error = %v", err)
	}

	// The global block must have landed as the wireguard app with the tunnel.
	apps, _ := cfg["apps"].(map[string]any)
	wgApp, _ := apps["wireguard"].(map[string]any)
	tunnels, _ := wgApp["tunnels"].(map[string]any)
	if _, ok := tunnels["home"].(map[string]any); !ok {
		t.Fatalf("adapted config lacks apps.wireguard.tunnels.home:\n%s", adapted)
	}

	transports := findWireguardTransports(cfg)
	if len(transports) != 1 {
		t.Fatalf("found %d wireguard transports in adapted config, want 1:\n%s", len(transports), adapted)
	}
	return transports[0]
}

// TestAdaptCaddyfileWireGuardTransport is AC8: a complete Caddyfile with the
// global wireguard block, a wireguard transport, and an https upstream adapts
// successfully, and the transport JSON carries a non-empty "tls" field —
// proving the adapt-time EnableTLS path (bare variant) and the tls_* option
// path (skip-verify variant) both land in the serialized config.
func TestAdaptCaddyfileWireGuardTransport(t *testing.T) {
	t.Run("https upstream with tls_insecure_skip_verify", func(t *testing.T) {
		tr := adaptWireguardCaddyfile(t, "\t\t\ttunnel home\n\t\t\ttls_insecure_skip_verify")
		if tr["tunnel"] != "home" {
			t.Fatalf(`transport "tunnel" = %v, want "home"`, tr["tunnel"])
		}
		tlsField, ok := tr["tls"].(map[string]any)
		if !ok {
			t.Fatalf(`transport "tls" field = %v, want a JSON object`, tr["tls"])
		}
		if tlsField["insecure_skip_verify"] != true {
			t.Fatalf("tls.insecure_skip_verify = %v, want true", tlsField["insecure_skip_verify"])
		}
	})

	t.Run("bare https upstream triggers EnableTLS", func(t *testing.T) {
		// No tls_* option in the transport block: the non-empty "tls" field
		// can only come from httpcaddyfile calling EnableTLS for the https
		// upstream during adaptation.
		tr := adaptWireguardCaddyfile(t, "\t\t\ttunnel home")
		if tr["tunnel"] != "home" {
			t.Fatalf(`transport "tunnel" = %v, want "home"`, tr["tunnel"])
		}
		if _, ok := tr["tls"].(map[string]any); !ok {
			t.Fatalf(`transport "tls" field = %v (%T), want a JSON object set by EnableTLS`, tr["tls"], tr["tls"])
		}
	})
}
