// Command hcg-vpnd is the HCG VPN gateway: WireGuard interfaces per
// workspace, isolation firewall, private DNS and the management API.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/client"
	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/firewall"
	"github.com/f1r3srp3nt/hcg-vpn/internal/gateway"
	"github.com/f1r3srp3nt/hcg-vpn/internal/identity"
	"github.com/f1r3srp3nt/hcg-vpn/internal/mgmt"
	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
	"github.com/f1r3srp3nt/hcg-vpn/internal/secretfile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/store"
	"github.com/f1r3srp3nt/hcg-vpn/internal/uem"
	"github.com/f1r3srp3nt/hcg-vpn/internal/version"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wg"
)

const usage = `hcg-vpnd — HCG VPN gateway (` + version.Version + `)

  hcg-vpnd serve          run the gateway
  hcg-vpnd check-config   validate gateway.json and print the isolation firewall
  hcg-vpnd check-issuer   validate the pinned HCG Connect issuer's discovery and keys (network)
  hcg-vpnd init           create keys and print the management identity
  hcg-vpnd admin ...      administer the local gateway:
      workspaces | devices <ws> | invite <ws> <subject> [--ttl MIN]
      revoke <device-id> [--reason R] | remove-member <ws> <subject>
      health | audit [--limit N]
  hcg-vpnd version

Flags: --config FILE (default /etc/hcg-vpn/gateway.json), --state-dir DIR (default /var/lib/hcg-vpn)
`

type globals struct{ config, state string }

func flags(fs *flag.FlagSet) *globals {
	g := &globals{}
	fs.StringVar(&g.config, "config", envOr("HCG_VPN_CONFIG", "/etc/hcg-vpn/gateway.json"), "gateway configuration")
	fs.StringVar(&g.state, "state-dir", envOr("HCG_VPN_STATE", "/var/lib/hcg-vpn"), "state and key directory")
	return g
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// parse allows flags before and after positional arguments.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			os.Exit(2)
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "check-config":
		err = checkConfig(os.Args[2:])
	case "check-issuer":
		err = checkIssuer(os.Args[2:])
	case "init":
		err = initCmd(os.Args[2:])
	case "admin":
		err = admin(os.Args[2:])
	case "version", "--version":
		fmt.Printf("%s %s (%s, %s)\n", version.ProductName, version.Version, version.ProductID, version.Protocol)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func checkConfig(args []string) error {
	fs := flag.NewFlagSet("check-config", flag.ExitOnError)
	g := flags(fs)
	parse(fs, args)
	cfg, err := model.Load(g.config)
	if err != nil {
		return err
	}
	if cfg.Authority.Mode == model.AuthorityHCGConnect {
		cc, err := identity.ParseConnectConfig(cfg.Authority.HCGConnect, cfg.Environment == model.EnvProduction)
		if err != nil {
			return err
		}
		fmt.Printf("# HCG Connect issuer pinned: %s (%s); verify it live with: hcg-vpnd check-issuer\n", cc.Issuer, identity.MigrationContract)
	}
	fmt.Printf("# %s: valid (%s, environment %s, %d workspaces)\n", g.config, cfg.GatewayID, cfg.Environment, len(cfg.Workspaces))
	fmt.Print(firewall.Render(firewall.Input{Config: cfg}))
	return nil
}

func open(g *globals) (model.Config, *secretfile.Dir, *mgmt.Keys, error) {
	cfg, err := model.Load(g.config)
	if err != nil {
		return cfg, nil, nil, err
	}
	if err := os.MkdirAll(g.state, 0o700); err != nil {
		return cfg, nil, nil, err
	}
	sec, err := secretfile.Open(filepath.Join(g.state, "keys"))
	if err != nil {
		return cfg, nil, nil, err
	}
	keys, err := mgmt.LoadOrCreateKeys(sec, cfg)
	return cfg, sec, keys, err
}

// checkIssuer validates the pinned HCG Connect issuer's discovery document
// and key set over the network, exactly as the gateway will.
func checkIssuer(args []string) error {
	fs := flag.NewFlagSet("check-issuer", flag.ExitOnError)
	g := flags(fs)
	parse(fs, args)
	cfg, err := model.Load(g.config)
	if err != nil {
		return err
	}
	if cfg.Authority.Mode != model.AuthorityHCGConnect {
		return fmt.Errorf("authority is %q; no HCG Connect issuer is configured", cfg.Authority.Mode)
	}
	cc, err := identity.ParseConnectConfig(cfg.Authority.HCGConnect, cfg.Environment == model.EnvProduction)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := identity.NewHCGConnect(cc, nil, nil).Qualify(ctx); err != nil {
		return fmt.Errorf("issuer %s is NOT trusted: %w", cc.Issuer, err)
	}
	fmt.Printf("issuer %s: discovery and signing keys valid under %s (environment %s)\n", cc.Issuer, identity.MigrationContract, cfg.Environment)
	return nil
}

func initCmd(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	g := flags(fs)
	parse(fs, args)
	cfg, sec, keys, err := open(g)
	if err != nil {
		return err
	}
	fmt.Printf("HCG VPN gateway %s (%s environment)\n", cfg.GatewayID, cfg.Environment)
	fmt.Printf("  management API:          %s\n", cfg.ManagementURL)
	fmt.Printf("  management TLS (SPKI):   %s\n", keys.TLSFingerprint)
	for _, w := range cfg.Workspaces {
		k, err := gateway.WorkspaceKey(sec, w.ID)
		if err != nil {
			return err
		}
		fmt.Printf("  workspace %-10s %s  port %d  key %s\n", w.ID, w.Prefix(), w.ListenPort, k.Public())
	}
	fmt.Printf("  keys directory:          %s (0700, root only)\n", sec.Path())
	if keys.AdminToken != "" {
		fmt.Printf("  TEST administrator token is stored in %s/%s (never share it)\n", sec.Path(), mgmt.AdminTokenFile)
	}
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	g := flags(fs)
	parse(fs, args)
	logger := log.New(os.Stderr, "hcg-vpnd ", log.LstdFlags)
	cfg, sec, keys, err := open(g)
	if err != nil {
		return err
	}
	if cfg.Environment == model.EnvProduction {
		logger.Printf("PRODUCTION gateway, approved by %s on %s (%s)", cfg.ProductionApproval.ApprovedBy, cfg.ProductionApproval.ApprovedAt, cfg.ProductionApproval.Reference)
	} else {
		logger.Printf("TEST environment gateway %s", cfg.GatewayID)
	}
	st, err := store.Open(filepath.Join(g.state, "state.json"))
	if err != nil {
		return err
	}
	var auth identity.Authorizer
	switch cfg.Authority.Mode {
	case model.AuthorityLocal:
		auth = identity.NewLocalAdmin(keys.AdminToken)
	case model.AuthorityHCGConnect:
		cc, err := identity.ParseConnectConfig(cfg.Authority.HCGConnect, cfg.Environment == model.EnvProduction)
		if err != nil {
			return err
		}
		hc := identity.NewHCGConnect(cc, nil, nil)
		// Tunnels do not depend on HCG Connect, so the gateway starts even when
		// the issuer cannot be validated; every token is refused until it can.
		qctx, qcancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := hc.Qualify(qctx); err != nil {
			logger.Printf("WARNING: HCG Connect issuer %s is not trusted yet (%v); sign-ins and administration through HCG Connect are refused until it validates", cc.Issuer, err)
		} else {
			logger.Printf("HCG Connect issuer %s validated (%s)", cc.Issuer, identity.MigrationContract)
		}
		qcancel()
		auth = hc
	}
	trust, err := uem.New(cfg.UEM)
	if err != nil {
		return err
	}
	var wgb wg.Backend = wg.Kernel{}
	if cfg.WireGuard.Mode == "userspace" {
		wgb = wg.Userspace{UAPI: true}
	}
	var fw firewall.Backend = firewall.NFT{}
	if cfg.Firewall.Backend == "none" {
		fw = firewall.None{}
		logger.Printf("WARNING: firewall backend \"none\": workspace isolation is NOT enforced (TEST only)")
	}
	gw := gateway.New(gateway.Options{Config: cfg, Secrets: sec, Store: st, WG: wgb, Firewall: fw, Logger: logger})
	if err := gw.Start(); err != nil {
		gw.Stop()
		return err
	}
	defer gw.Stop()
	srv := &mgmt.Server{Config: cfg, Store: st, Gateway: gw, Auth: auth, Trust: trust, Keys: keys, Logger: logger}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go gw.Run(ctx, 30*time.Second)
	logger.Printf("management API on %s (%s), TLS SPKI %s, authority %s, UEM %s", cfg.ManagementListen, cfg.ManagementURL, keys.TLSFingerprint, auth.Mode(), trust.Mode())
	if err := srv.Serve(ctx, cfg.ManagementListen); err != nil {
		return err
	}
	logger.Printf("shutting down")
	return nil
}

// ---------- admin client ----------

func admin(args []string) error {
	fs := flag.NewFlagSet("admin", flag.ExitOnError)
	g := flags(fs)
	ttl := fs.Int("ttl", 15, "invitation lifetime in minutes")
	reason := fs.String("reason", "", "revocation reason")
	limit := fs.Int("limit", 50, "number of audit events")
	asJSON := fs.Bool("json", false, "print JSON")
	pos := parse(fs, args)
	if len(pos) == 0 {
		fmt.Print(usage)
		return errors.New("admin needs a subcommand")
	}
	cfg, err := model.Load(g.config)
	if err != nil {
		return err
	}
	sec, err := secretfile.Open(filepath.Join(g.state, "keys"))
	if err != nil {
		return err
	}
	keys, err := mgmt.LoadOrCreateKeys(sec, cfg)
	if err != nil {
		return err
	}
	tok := os.Getenv("HCG_VPN_ADMIN_TOKEN") // an HCG Connect token in production
	if tok == "" {
		tok = keys.AdminToken
	}
	_, port, _ := net.SplitHostPort(cfg.ManagementListen)
	base := "https://127.0.0.1:" + port
	c := &api{base: base, token: tok, hc: client.PinnedHTTPClient(keys.TLSFingerprint)}
	var out any
	switch pos[0] {
	case "workspaces":
		var r struct{ Workspaces []contracts.Workspace }
		if err := c.do("GET", "/v1/admin/workspaces", nil, &r); err != nil {
			return err
		}
		if *asJSON {
			out = r
			break
		}
		for _, w := range r.Workspaces {
			fmt.Printf("%-10s %-26s %-16s port %-5d active %-3d revoked %-3d p2p %-5v resources:", w.ID, w.Name, w.Subnet, w.ListenPort, w.ActiveDevices, w.RevokedDevices, w.AllowPeerToPeer)
			for _, r := range w.Resources {
				fmt.Printf(" %s(%s %s %v)", r.Name, r.CIDR, r.Protocol, r.Ports)
			}
			fmt.Println()
		}
		return nil
	case "devices":
		if len(pos) != 2 {
			return errors.New("usage: admin devices <workspace>")
		}
		var r struct{ Devices []contracts.Device }
		if err := c.do("GET", "/v1/admin/workspaces/"+url.PathEscape(pos[1])+"/devices", nil, &r); err != nil {
			return err
		}
		if *asJSON {
			out = r
			break
		}
		for _, d := range r.Devices {
			hs := "never"
			if d.LastHandshakeAt != nil {
				hs = time.Since(*d.LastHandshakeAt).Round(time.Second).String() + " ago"
			}
			fmt.Printf("%s  %-8s %-14s %-7s %-28s %-28s handshake %s\n", d.ID, d.Status, d.Address, d.Platform, d.Subject, d.Name, hs)
		}
		return nil
	case "invite":
		if len(pos) != 3 {
			return errors.New("usage: admin invite <workspace> <subject>")
		}
		var r contracts.InvitationCreateResponse
		if err := c.do("POST", "/v1/admin/workspaces/"+url.PathEscape(pos[1])+"/invitations", contracts.InvitationCreateRequest{Subject: pos[2], TTLMinutes: *ttl}, &r); err != nil {
			return err
		}
		if *asJSON {
			out = r
			break
		}
		fmt.Printf("Invitation %s for %s in %s (single use, expires %s):\n\n%s\n", r.ID, pos[2], pos[1], r.ExpiresAt.Format(time.RFC3339), r.Invitation)
		return nil
	case "revoke":
		if len(pos) != 2 {
			return errors.New("usage: admin revoke <device-id>")
		}
		var r struct{ Device contracts.Device }
		if err := c.do("POST", "/v1/admin/devices/"+url.PathEscape(pos[1])+"/revoke", map[string]string{"reason": *reason}, &r); err != nil {
			return err
		}
		out = r
	case "remove-member":
		if len(pos) != 3 {
			return errors.New("usage: admin remove-member <workspace> <subject>")
		}
		var r map[string]any
		if err := c.do("POST", "/v1/admin/workspaces/"+url.PathEscape(pos[1])+"/members/"+url.PathEscape(pos[2])+"/remove", nil, &r); err != nil {
			return err
		}
		out = r
	case "health":
		var r contracts.GatewayHealth
		if err := c.do("GET", "/v1/admin/gateway/health", nil, &r); err != nil {
			return err
		}
		out = r
	case "audit":
		var r map[string]any
		if err := c.do("GET", "/v1/admin/audit?limit="+strconv.Itoa(*limit), nil, &r); err != nil {
			return err
		}
		out = r
	default:
		return fmt.Errorf("unknown admin command %q", pos[0])
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	return nil
}

type api struct {
	base, token string
	hc          *http.Client
}

func (a *api) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e contracts.Error
		_ = json.Unmarshal(data, &e)
		return fmt.Errorf("%s (HTTP %d, %s)", strings.TrimSpace(e.Error), resp.StatusCode, e.Code)
	}
	return json.Unmarshal(data, out)
}
