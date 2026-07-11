package caddywireguard

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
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
