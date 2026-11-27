// Package gateway runs the HCG VPN gateway: one WireGuard interface, one
// DNS responder and one firewall policy section per workspace, converged
// from the persisted state (store) by Reconcile.
//
// Reconcile is idempotent and runs at start (gateway restart recovery), after
// every change (enrollment, revocation, member removal) and periodically, so
// manual drift (a flushed firewall, a removed peer) is repaired.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/dnsserver"
	"github.com/f1r3srp3nt/hcg-vpn/internal/firewall"
	"github.com/f1r3srp3nt/hcg-vpn/internal/hcgserver"
	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
	"github.com/f1r3srp3nt/hcg-vpn/internal/netcfg"
	"github.com/f1r3srp3nt/hcg-vpn/internal/secretfile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/store"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wg"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

// Options configures a gateway.
type Options struct {
	Config   model.Config
	Secrets  *secretfile.Dir
	Store    *store.Store
	WG       wg.Backend
	Firewall firewall.Backend
	Run      netcfg.Runner
	Logger   *log.Logger
	Now      func() time.Time
	// EnsureForwarding turns IPv4 forwarding on (default: /proc sysctl).
	EnsureForwarding func() error
	// DNSAddr is where a workspace's DNS responder listens (default:
	// the workspace gateway address, port 53).
	DNSAddr func(model.WorkspaceConfig) string
}

type workspace struct {
	cfg  model.WorkspaceConfig
	key  wgkey.PrivateKey
	dev  wg.Device
	dns  *dnsserver.Server
	addr netip.Prefix
}

// Gateway is a running gateway.
type Gateway struct {
	o   Options
	mu  sync.Mutex
	ws  map[string]*workspace
	ord []string

	fwHash    string
	lastSync  time.Time
	serverMu  sync.Mutex
	serverRes *hcgserver.Result
	serverAt  time.Time
}

// New prepares a gateway; Start brings it up.
func New(o Options) *Gateway {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = log.Default()
	}
	if o.Run == nil {
		o.Run = netcfg.Exec
	}
	if o.EnsureForwarding == nil {
		o.EnsureForwarding = func() error {
			if netcfg.IPForwarding() {
				return nil
			}
			return netcfg.EnableIPForwarding()
		}
	}
	if o.DNSAddr == nil {
		o.DNSAddr = func(w model.WorkspaceConfig) string { return netip.AddrPortFrom(w.GatewayAddr(), 53).String() }
	}
	return &Gateway{o: o, ws: map[string]*workspace{}}
}

// KeyName is the secret file holding a workspace's WireGuard private key.
func KeyName(wsID string) string { return "wg-" + wsID + ".key" }

// WorkspaceKey loads or creates a workspace's private key.
func WorkspaceKey(sec *secretfile.Dir, wsID string) (wgkey.PrivateKey, error) {
	b, err := sec.Read(KeyName(wsID))
	if err == nil {
		return wgkey.ParsePrivate(strings.TrimSpace(string(b)))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return wgkey.PrivateKey{}, err
	}
	k, err := wgkey.Generate()
	if err != nil {
		return k, err
	}
	return k, sec.Write(KeyName(wsID), []byte(k.Base64()+"\n"))
}

// Start creates interfaces, DNS responders and the firewall, then reconciles.
func (g *Gateway) Start() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.o.EnsureForwarding(); err != nil {
		return fmt.Errorf("enable IPv4 forwarding: %w", err)
	}
	for _, wc := range g.o.Config.Workspaces {
		k, err := WorkspaceKey(g.o.Secrets, wc.ID)
		if err != nil {
			return fmt.Errorf("workspace %s key: %w", wc.ID, err)
		}
		dev, err := g.o.WG.Open(wc.Interface(), g.o.Config.WireGuard.MTU)
		if err != nil {
			return fmt.Errorf("workspace %s interface: %w", wc.ID, err)
		}
		addr := netip.PrefixFrom(wc.GatewayAddr(), wc.Prefix().Bits())
		if _, err := netcfg.Apply(g.o.Run, netcfg.Config{Interface: dev.Name(), MTU: g.o.Config.WireGuard.MTU, Addresses: []netip.Prefix{addr}}); err != nil {
			dev.Close()
			return fmt.Errorf("workspace %s address: %w", wc.ID, err)
		}
		w := &workspace{cfg: wc, key: k, dev: dev, addr: addr}
		g.ws[wc.ID] = w
		g.ord = append(g.ord, wc.ID)
		// Apply keys and listen port before DNS so the interface is usable.
		if err := dev.Configure(wg.DeviceConfig{PrivateKey: k, ListenPort: wc.ListenPort}); err != nil {
			return fmt.Errorf("workspace %s configure: %w", wc.ID, err)
		}
		srv, err := dnsserver.Listen(g.o.DNSAddr(wc), g.zone(wc))
		if err != nil {
			return fmt.Errorf("workspace %s DNS: %w", wc.ID, err)
		}
		w.dns = srv
		g.o.Logger.Printf("workspace %s (%s): interface %s, %s, port %d, public key %s", wc.ID, wc.Kind, dev.Name(), addr, wc.ListenPort, k.Public())
	}
	if err := g.reconcileLocked("start"); err != nil {
		return err
	}
	g.audit("system", "gateway.started", "", g.o.Config.GatewayID, fmt.Sprintf("%d workspaces, environment %s", len(g.ws), g.o.Config.Environment))
	return nil
}

func (g *Gateway) zone(wc model.WorkspaceConfig) dnsserver.Zone {
	rel := map[string]netip.Addr{}
	for _, r := range wc.DNSRecords {
		rel[r.Name] = netip.MustParseAddr(r.Address)
	}
	return dnsserver.NewZone(wc.DNSDomain, wc.GatewayAddr(), rel)
}

// PublicKey returns a workspace's gateway public key.
func (g *Gateway) PublicKey(wsID string) (wgkey.PublicKey, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	w, ok := g.ws[wsID]
	if !ok {
		return wgkey.PublicKey{}, false
	}
	return w.key.Public(), true
}

// Reconcile converges peers and firewall to the store.
func (g *Gateway) Reconcile(reason string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reconcileLocked(reason)
}

func (g *Gateway) reconcileLocked(reason string) error {
	active := map[string][]store.Device{}
	g.o.Store.View(func(st *store.State) {
		for _, d := range st.Devices {
			if d.Status == contracts.DeviceActive {
				active[d.Workspace] = append(active[d.Workspace], d)
			}
		}
	})
	addrs := map[string][]netip.Addr{}
	var errs []error
	// Firewall first when devices are removed, so a revoked address is
	// blocked before (and independently of) the peer removal.
	for _, id := range g.ord {
		for _, d := range active[id] {
			if a, err := netip.ParseAddr(d.Address); err == nil {
				addrs[id] = append(addrs[id], a)
			}
		}
	}
	rules := firewall.Render(firewall.Input{Config: g.o.Config, Devices: addrs})
	h := firewall.Hash(rules)
	loaded, _ := g.o.Firewall.Loaded()
	if h != g.fwHash || (!loaded && g.o.Firewall.Name() != "none") {
		if err := g.o.Firewall.Apply(rules); err != nil {
			errs = append(errs, fmt.Errorf("firewall: %w", err))
		} else {
			g.fwHash = h
		}
	}
	for _, id := range g.ord {
		w := g.ws[id]
		cfg := wg.DeviceConfig{PrivateKey: w.key, ListenPort: w.cfg.ListenPort}
		for _, d := range active[id] {
			pk, err := wgkey.ParsePublic(d.PublicKey)
			if err != nil {
				errs = append(errs, fmt.Errorf("device %s: %w", d.ID, err))
				continue
			}
			a, err := netip.ParseAddr(d.Address)
			if err != nil || !w.cfg.Prefix().Contains(a) {
				errs = append(errs, fmt.Errorf("device %s: address %s outside workspace", d.ID, d.Address))
				continue
			}
			cfg.Peers = append(cfg.Peers, wg.PeerConfig{PublicKey: pk, AllowedIPs: []netip.Prefix{netip.PrefixFrom(a, 32)}})
		}
		if err := w.dev.Configure(cfg); err != nil {
			errs = append(errs, fmt.Errorf("workspace %s peers: %w", id, err))
		}
		if w.dns != nil {
			w.dns.SetZone(g.zone(w.cfg))
		}
	}
	g.lastSync = g.o.Now()
	if err := errors.Join(errs...); err != nil {
		g.o.Logger.Printf("reconcile (%s) failed: %v", reason, err)
		return err
	}
	if reason != "periodic" {
		g.o.Logger.Printf("reconciled (%s)", reason)
	}
	return nil
}

// Run reconciles periodically until ctx ends.
func (g *Gateway) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = g.Reconcile("periodic")
		}
	}
}

// Handshakes returns the last handshake per device public key.
func (g *Gateway) Handshakes() map[string]time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]time.Time{}
	for _, w := range g.ws {
		st, err := w.dev.Stats()
		if err != nil {
			continue
		}
		for _, p := range st.Peers {
			if !p.LastHandshake.IsZero() {
				out[p.PublicKey.String()] = p.LastHandshake
			}
		}
	}
	return out
}

// Health reports the gateway's state.
func (g *Gateway) Health(ctx context.Context) contracts.GatewayHealth {
	g.mu.Lock()
	now := g.o.Now()
	h := contracts.GatewayHealth{Format: contracts.FormatGatewayHealth, GatewayID: g.o.Config.GatewayID,
		Environment: g.o.Config.Environment, CheckedAt: now.UTC(), IPForwarding: netcfg.IPForwarding(), Problems: []string{}}
	h.Firewall.Backend = g.o.Firewall.Name()
	h.Firewall.RulesetSHA256 = g.fwHash
	loaded, err := g.o.Firewall.Loaded()
	h.Firewall.Loaded = loaded && err == nil
	if g.o.Firewall.Name() == "none" {
		h.Problems = append(h.Problems, "no firewall backend: workspace isolation is NOT enforced (TEST only)")
	} else if !h.Firewall.Loaded {
		h.Problems = append(h.Problems, "the isolation firewall is not loaded")
	}
	if !h.IPForwarding {
		h.Problems = append(h.Problems, "IPv4 forwarding is off")
	}
	for _, id := range g.ord {
		w := g.ws[id]
		ih := contracts.InterfaceHealth{Workspace: id, Name: w.dev.Name(), ListenPort: w.cfg.ListenPort}
		st, err := w.dev.Stats()
		if err != nil {
			h.Problems = append(h.Problems, fmt.Sprintf("%s: %v", w.dev.Name(), err))
		} else {
			ih.Up = netcfg.UDPListening(w.cfg.ListenPort)
			ih.Peers = len(st.Peers)
			for _, p := range st.Peers {
				if !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) < contracts.HandshakeFreshness {
					ih.PeersWithRecentHandshake++
				}
			}
		}
		ih.DNSListening = w.dns != nil && w.dns.Running()
		if !ih.Up {
			h.Problems = append(h.Problems, fmt.Sprintf("%s is not listening on port %d", w.dev.Name(), w.cfg.ListenPort))
		}
		if !ih.DNSListening {
			h.Problems = append(h.Problems, fmt.Sprintf("DNS for %s is not running", id))
		}
		h.Interfaces = append(h.Interfaces, ih)
	}
	g.mu.Unlock()
	if s := g.o.Config.HCGServer; s != nil {
		r := g.hcgServer(ctx)
		h.HCGServer = &contracts.HCGServerHealth{Configured: r.Configured, Reachable: r.Reachable,
			IdentityVerified: r.IdentityVerified, DeviceLink: r.DeviceLink, Detail: r.Detail}
		if !r.IdentityVerified {
			h.Problems = append(h.Problems, "HCG Server "+s.Name+": "+r.Detail)
		}
	}
	switch {
	case len(h.Problems) == 0:
		h.Status = "ok"
	case !h.IPForwarding || len(h.Interfaces) == 0:
		h.Status = "failed"
	default:
		h.Status = "degraded"
	}
	return h
}

func (g *Gateway) hcgServer(ctx context.Context) hcgserver.Result {
	g.serverMu.Lock()
	defer g.serverMu.Unlock()
	if g.serverRes != nil && g.o.Now().Sub(g.serverAt) < 30*time.Second {
		return *g.serverRes
	}
	s := g.o.Config.HCGServer
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r := hcgserver.Probe(cctx, s.Address, s.Fingerprint)
	g.serverRes, g.serverAt = &r, g.o.Now()
	return r
}

// Stop closes interfaces and DNS. The firewall table stays: it matches only
// HCG VPN interfaces and keeps isolation in place until the next start.
func (g *Gateway) Stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, id := range g.ord {
		w := g.ws[id]
		if w.dns != nil {
			w.dns.Close()
		}
		w.dev.Close()
	}
}

func (g *Gateway) audit(actor, action, ws, target, detail string) {
	_ = g.o.Store.Update(func(st *store.State) error {
		st.Audit = append(st.Audit, contracts.AuditEvent{At: g.o.Now().UTC(), Actor: actor, Action: action, Workspace: ws, Target: target, Detail: detail})
		return nil
	})
}
