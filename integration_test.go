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
//	                                         DNS :53 / UDP echo :5353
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
	"errors"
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
	anytls "github.com/evaneonf/caddy-anytls"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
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

	// tunnelDNSName is served by the DNS server inside the tunnel and points
	// at peer B, so the outbound must resolve it through the tunnel.
	tunnelDNSName = "target.itest"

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
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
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

	// In-tunnel DNS and UDP echo servers exercise the outbound's own target
	// resolution and its UDP path.
	peerB := netip.MustParseAddr(peerBAddr)
	startTunnelDNSServer(t, bNet, netip.AddrPortFrom(peerB, 53), tunnelDNSName+".", peerB)
	echoAddr := netip.AddrPortFrom(peerB, 5353)
	startTunnelUDPEcho(t, bNet, echoAddr)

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
						"dns": ["%s"],
						"log_level": "silent"
					}
				}
			}
		}
	}`, aPriv, bPub, bPort, peerAAddr, peerBAddr)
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

		dialCtx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
		defer cancel()

		target := M.ParseSocksaddr(net.JoinHostPort(peerBAddr, "80"))

		// The peers live in 10.7.0.0/24, so the default policy refuses them
		// before any dial happens.
		if _, err := o.DialContext(dialCtx, target); !errors.Is(err, errPrivateTargetDenied) {
			t.Fatalf("DialContext(%s) under the default policy error = %v, want %v", target, err, errPrivateTargetDenied)
		}
		o.AllowPrivateTargets = true

		// A literal target dials straight through the tunnel.
		conn, err := o.DialContext(dialCtx, target)
		if err != nil {
			t.Fatalf("Outbound.DialContext(%s) error = %v", target, err)
		}
		if body := httpGetOverConn(t, conn, "http://"+peerBAddr+"/"); body != tunnelHTTPBody {
			t.Fatalf("body = %q, want %q", body, tunnelHTTPBody)
		}

		// A domain target is resolved by the DNS server inside the tunnel,
		// policy-checked, and dialed through the same tunnel.
		domainTarget := M.ParseSocksaddr(tunnelDNSName + ":80")
		conn, err = o.DialContext(dialCtx, domainTarget)
		if err != nil {
			t.Fatalf("Outbound.DialContext(%s) error = %v", domainTarget, err)
		}
		if body := httpGetOverConn(t, conn, "http://"+tunnelDNSName+"/"); body != tunnelHTTPBody {
			t.Fatalf("body = %q, want %q", body, tunnelHTTPBody)
		}

		// UDP: literal and domain targets both reach the in-tunnel echo
		// server, and the echo comes back attributed to the literal address.
		pc, err := o.OpenPacket(dialCtx)
		if err != nil {
			t.Fatalf("Outbound.OpenPacket() error = %v", err)
		}
		defer pc.Close()
		echoPort := strconv.Itoa(int(echoAddr.Port()))
		for _, dest := range []M.Socksaddr{
			M.ParseSocksaddr(net.JoinHostPort(peerBAddr, echoPort)),
			M.ParseSocksaddr(tunnelDNSName + ":" + echoPort),
		} {
			payload := []byte("ping " + dest.String())
			if err := pc.WritePacket(payload, dest); err != nil {
				t.Fatalf("WritePacket(%s) error = %v", dest, err)
			}
			got, source := readPacketWithin(t, pc, integrationTimeout)
			if string(got) != string(payload) {
				t.Fatalf("echo for %s = %q, want %q", dest, got, payload)
			}
			if want := M.SocksaddrFromNetIP(echoAddr); source != want {
				t.Fatalf("echo source for %s = %v, want %v", dest, source, want)
			}
		}
	})
}

// startTunnelDNSServer answers A queries for name (fully qualified, with the
// trailing dot) with answer on the peer's netstack. Every other question gets
// an empty NOERROR reply so the resolver's AAAA lookup completes at once.
func startTunnelDNSServer(t *testing.T, tnet *netstack.Net, listen netip.AddrPort, name string, answer netip.Addr) {
	t.Helper()
	pc, err := tnet.ListenUDPAddrPort(listen)
	if err != nil {
		t.Fatalf("netstack ListenUDPAddrPort(%s) error = %v", listen, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reply, err := buildDNSReply(buf[:n], name, answer)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(reply, from)
		}
	}()
}

// buildDNSReply echoes the query's questions and adds an A record for name.
func buildDNSReply(query []byte, name string, answer netip.Addr) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return nil, err
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 header.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   header.RecursionDesired,
		RecursionAvailable: true,
	})
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	for _, q := range questions {
		if err := builder.Question(q); err != nil {
			return nil, err
		}
	}
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	for _, q := range questions {
		if q.Type != dnsmessage.TypeA || !strings.EqualFold(q.Name.String(), name) {
			continue
		}
		err := builder.AResource(
			dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: answer.As4()},
		)
		if err != nil {
			return nil, err
		}
	}
	return builder.Finish()
}

// startTunnelUDPEcho reflects every datagram back to its sender on the
// peer's netstack.
func startTunnelUDPEcho(t *testing.T, tnet *netstack.Net, listen netip.AddrPort) {
	t.Helper()
	pc, err := tnet.ListenUDPAddrPort(listen)
	if err != nil {
		t.Fatalf("netstack ListenUDPAddrPort(%s) error = %v", listen, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
}

// httpGetOverConn sends one GET for rawURL over an established tunnel
// connection and returns the response body. It closes conn.
func httpGetOverConn(t *testing.T, conn net.Conn, rawURL string) string {
	t.Helper()
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(integrationTimeout)); err != nil {
		t.Fatalf("SetDeadline() error = %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatalf("writing request over tunnel conn: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("http.ReadResponse() error = %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading body: %v", err)
	}
	return string(body)
}

// readPacketWithin reads one datagram from pc, failing the test if none
// arrives within timeout. On timeout it closes pc to unblock the reader.
func readPacketWithin(t *testing.T, pc anytls.PacketConn, timeout time.Duration) ([]byte, M.Socksaddr) {
	t.Helper()
	type packet struct {
		data   []byte
		source M.Socksaddr
		err    error
	}
	packets := make(chan packet, 1)
	go func() {
		buf := make([]byte, 1500)
		n, source, err := pc.ReadPacket(buf)
		packets <- packet{data: buf[:n], source: source, err: err}
	}()
	select {
	case p := <-packets:
		if p.err != nil {
			t.Fatalf("ReadPacket() error = %v", p.err)
		}
		return p.data, p.source
	case <-time.After(timeout):
		_ = pc.Close()
		t.Fatal("ReadPacket() timed out")
	}
	return nil, M.Socksaddr{}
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

// TestAdaptCaddyfileAnyTLSOutbound loads a complete Caddyfile in which the
// anytls listener wrapper references this outbound by name. caddy-anytls
// asserts its Outbound interface while adapting, so this is the end-to-end
// check that the plugin still satisfies the contract of v0.5.1, which also
// requires sni.
func TestAdaptCaddyfileAnyTLSOutbound(t *testing.T) {
	adapter := caddyconfig.GetAdapter("caddyfile")
	if adapter == nil {
		t.Fatal(`caddyconfig.GetAdapter("caddyfile") = nil`)
	}

	input := `{
	wireguard {
		tunnel home {
			private_key aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMDA=
			peer_public_key d29ybGQtd29ybGQtd29ybGQtd29ybGQtd29ybGQtMDA=
			endpoint home.example.com:51820
			address 10.7.0.2/32
		}
	}
	servers :443 {
		listener_wrappers {
			anytls {
				sni example.com
				outbound home wireguard {
					tunnel home
					allow_private_targets
				}
				default_outbound home
				user phone-1 strong-password
				user laptop-1 another-password direct
			}
		}
	}
}

example.com {
	respond "ok"
}
`
	adapted, warnings, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatalf("Adapt() error = %v (warnings: %v)", err, warnings)
	}

	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					ListenerWrappers []json.RawMessage `json:"listener_wrappers"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &cfg); err != nil {
		t.Fatalf("json.Unmarshal(adapted config) error = %v", err)
	}

	var wrapper struct {
		Wrapper         string `json:"wrapper"`
		DefaultOutbound string `json:"default_outbound"`
		Outbounds       map[string]struct {
			Dialer              string `json:"dialer"`
			Tunnel              string `json:"tunnel"`
			AllowPrivateTargets bool   `json:"allow_private_targets"`
		} `json:"outbounds"`
	}
	var found bool
	for _, server := range cfg.Apps.HTTP.Servers {
		for _, raw := range server.ListenerWrappers {
			if err := json.Unmarshal(raw, &wrapper); err != nil {
				t.Fatalf("json.Unmarshal(listener wrapper) error = %v", err)
			}
			if wrapper.Wrapper == "anytls" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("adapted config has no anytls listener wrapper:\n%s", adapted)
	}
	if wrapper.DefaultOutbound != "home" {
		t.Fatalf("default_outbound = %q, want home", wrapper.DefaultOutbound)
	}
	home, ok := wrapper.Outbounds["home"]
	if !ok {
		t.Fatalf("adapted anytls wrapper lacks outbound home:\n%s", adapted)
	}
	if home.Dialer != "wireguard" || home.Tunnel != "home" || !home.AllowPrivateTargets {
		t.Fatalf("outbound home = %+v, want dialer wireguard, tunnel home, allow_private_targets true", home)
	}
}
