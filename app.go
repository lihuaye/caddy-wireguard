package caddywireguard

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(&App{})
	httpcaddyfile.RegisterGlobalOption("wireguard", parseGlobalWireguard)
}

// App is the `wireguard` Caddy app. It owns named userspace WireGuard tunnels
// that other modules (the reverse_proxy transport, the anytls outbound)
// reference by name and share: a WireGuard peer roams its endpoint to the most
// recent traffic source, so the same key pair must never back more than one
// device in a process — every referrer of a named tunnel gets the same device.
//
// The app owns the tunnel lifecycle: it builds the devices in Provision and
// tears them down in Cleanup. Referrers only borrow *Tunnel handles and must
// never close them.
type App struct {
	// Tunnels defines the named tunnels, keyed by tunnel name. Each value
	// takes the same parameters as the inline anytls outbound configuration.
	Tunnels map[string]*TunnelConfig `json:"tunnels,omitempty"`

	// tunnels maps tunnel name to the running device. It is populated
	// incrementally by Provision (single-threaded) and read-only afterwards,
	// so lookups need no locking. On a mid-Provision failure it holds the
	// tunnels built so far, which Cleanup then reclaims.
	tunnels map[string]*Tunnel
	logger  *zap.Logger
}

// CaddyModule returns the Caddy module information.
func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "wireguard",
		New: func() caddy.Module { return new(App) },
	}
}

// Provision brings up every configured tunnel. A nil/empty Tunnels map is
// valid (the app may be probed by referrers before any tunnel is defined).
// Tunnels are built in sorted name order so failures are deterministic; if one
// fails, the ones already built are reclaimed by the Cleanup call that Caddy
// issues immediately after a failed Provision.
func (a *App) Provision(ctx caddy.Context) error {
	a.logger = ctx.Logger()
	a.tunnels = make(map[string]*Tunnel, len(a.Tunnels))
	for _, name := range slices.Sorted(maps.Keys(a.Tunnels)) {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("wireguard tunnel name must not be empty")
		}
		cfg := a.Tunnels[name]
		if cfg == nil {
			return fmt.Errorf("wireguard tunnel %q: configuration must not be null", name)
		}
		tunnel, err := cfg.buildTunnel(ctx, a.logger.With(zap.String("tunnel", name)))
		if err != nil {
			return fmt.Errorf("wireguard tunnel %q: %w", name, err)
		}
		a.tunnels[name] = tunnel
	}
	return nil
}

// Start implements caddy.App. The tunnels are already up after Provision;
// nothing more to do.
func (a *App) Start() error { return nil }

// Stop implements caddy.App. Tunnels are deliberately NOT closed here: during
// a reload the old config keeps draining while the new one is already running,
// and app Stop order is unspecified. Teardown happens in Cleanup.
func (a *App) Stop() error { return nil }

// Cleanup tears down all tunnels. It is idempotent and tolerates a partially
// built state (it is invoked right after a mid-Provision failure to reclaim
// the tunnels that did come up).
func (a *App) Cleanup() error {
	tunnels := a.tunnels
	a.tunnels = nil
	for _, tunnel := range tunnels {
		if tunnel == nil {
			continue
		}
		_ = tunnel.Close()
	}
	return nil
}

// Tunnel returns the running tunnel with the given name. Referrers call this
// during their own Provision; the returned tunnel is owned by the app and must
// not be closed by the caller.
func (a *App) Tunnel(name string) (*Tunnel, error) {
	if tunnel, ok := a.tunnels[name]; ok {
		return tunnel, nil
	}
	defined := slices.Sorted(maps.Keys(a.tunnels))
	if len(defined) == 0 {
		return nil, fmt.Errorf("unknown wireguard tunnel %q (no tunnels are defined in the wireguard app)", name)
	}
	return nil, fmt.Errorf("unknown wireguard tunnel %q (defined tunnels: %s)", name, strings.Join(defined, ", "))
}

// resolveTunnel looks up a named tunnel in the wireguard app on behalf of a
// referring module's Provision. Both failure modes are configuration errors
// reported at load time: a missing app — probed with AppIfConfigured so that
// ctx.App does not silently instantiate an empty one — and an unknown tunnel
// name. The returned tunnel is owned by the app; the caller borrows it and
// must never close it.
func resolveTunnel(ctx caddy.Context, name string) (*Tunnel, error) {
	appIface, err := ctx.AppIfConfigured("wireguard")
	if err != nil {
		if errors.Is(err, caddy.ErrNotConfigured) {
			return nil, fmt.Errorf("the wireguard app is not configured; add a global wireguard block defining tunnel %q", name)
		}
		return nil, err
	}
	return appIface.(*App).Tunnel(name)
}

// parseGlobalWireguard parses the `wireguard` global option block. Syntax:
//
//	wireguard {
//	    tunnel <name> {
//	        private_key   <key>
//	        peer_public_key <key>
//	        preshared_key <key>
//	        endpoint      <host:port>
//	        address       <ip...>
//	        allowed_ips   <cidr...>
//	        dns           <ip...>
//	        mtu           <int>
//	        persistent_keepalive <seconds>
//	        log_level     <level>
//	    }
//	}
func parseGlobalWireguard(d *caddyfile.Dispenser, existingVal any) (any, error) {
	if existingVal != nil {
		return nil, d.Err("wireguard global option defined more than once")
	}
	app := new(App)
	d.Next() // consume option name
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "tunnel":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			name := d.Val()
			if name == "" {
				return nil, d.Err("wireguard tunnel name must not be empty")
			}
			if d.NextArg() {
				return nil, d.ArgErr()
			}
			if _, dup := app.Tunnels[name]; dup {
				return nil, d.Errf("wireguard tunnel %q defined more than once", name)
			}
			cfg := new(TunnelConfig)
			for nesting := d.Nesting(); d.NextBlock(nesting); {
				matched, err := cfg.unmarshalCaddyfileOption(d)
				if err != nil {
					return nil, err
				}
				if !matched {
					return nil, d.Errf("unrecognized wireguard tunnel option %q", d.Val())
				}
			}
			if app.Tunnels == nil {
				app.Tunnels = make(map[string]*TunnelConfig)
			}
			app.Tunnels[name] = cfg
		default:
			return nil, d.Errf("unrecognized wireguard option %q", d.Val())
		}
	}
	return httpcaddyfile.App{
		Name:  "wireguard",
		Value: caddyconfig.JSON(app, nil),
	}, nil
}

// Interface guards
var (
	_ caddy.Module       = (*App)(nil)
	_ caddy.App          = (*App)(nil)
	_ caddy.Provisioner  = (*App)(nil)
	_ caddy.CleanerUpper = (*App)(nil)
)
