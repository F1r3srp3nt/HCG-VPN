// Command hcg-vpn is the HCG VPN device client (Linux and macOS): it
// enrolls this device, keeps its key, and drives the local helper that owns
// the tunnel.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/client"
	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/hcgmail"
	"github.com/f1r3srp3nt/hcg-vpn/internal/hcgserver"
	"github.com/f1r3srp3nt/hcg-vpn/internal/profile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/version"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wg"
)

const usage = `hcg-vpn — HCG VPN client (` + version.Version + `)
` + version.Tagline + `

  hcg-vpn enroll <hcgvpn1:…> [--name NAME]   join a workspace (creates a key on this device)
  hcg-vpn list                                enrolled workspaces
  hcg-vpn connect [--workspace WS]            connect through the helper
  hcg-vpn disconnect
  hcg-vpn status [--json]
  hcg-vpn diag [--json]                       connectivity diagnostics
  hcg-vpn export --workspace WS --out FILE    export the signed profile (no private key)
  hcg-vpn import FILE [--signing-key B64]     import a signed profile (verified)
  hcg-vpn forget --workspace WS               delete this device's key and profile
  hcg-vpn server-check --address IP:PORT --fingerprint HEX   verify HCG Server identity
  hcg-vpn mail-status [--host HOST]           what HCG Mail sees
  hcg-vpn helper                              run the helper daemon (root)
  hcg-vpn version

Environment: HCG_VPN_HOME (data), HCG_VPN_SOCKET (helper socket), HCG_VPN_STATUS_FILE
`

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
	cmds := map[string]func([]string) error{
		"enroll": enroll, "list": list, "connect": connect, "up": connect, "disconnect": disconnect, "down": disconnect,
		"status": status, "diag": diag, "export": export, "import": importCmd, "forget": forget,
		"server-check": serverCheck, "mail-status": mailStatus, "helper": helper,
	}
	switch os.Args[1] {
	case "version", "--version":
		fmt.Printf("%s %s (%s, %s)\n", version.ProductName, version.Version, version.ProductID, version.Protocol)
		return
	case "help", "-h", "--help":
		fmt.Print(usage)
		return
	}
	f, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Print(usage)
		os.Exit(2)
	}
	if err := f(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func openStore() (*client.Store, error) { return client.OpenStore(client.DefaultHome()) }

func pickWorkspace(s *client.Store, ws string) (string, error) {
	if ws != "" {
		return ws, nil
	}
	all := s.Workspaces()
	switch len(all) {
	case 0:
		return "", errors.New("this device is not enrolled in any workspace; run `hcg-vpn enroll <invitation>`")
	case 1:
		return all[0], nil
	}
	return "", fmt.Errorf("enrolled in several workspaces (%s); choose one with --workspace", strings.Join(all, ", "))
}

func enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	name := fs.String("name", "", "device name")
	platform := fs.String("platform", "", "platform (default: this OS)")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: hcg-vpn enroll <hcgvpn1:…>")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	inv, err := profile.ParseInvitation(pos[0], time.Now())
	if err != nil {
		return err
	}
	if *name == "" {
		h, _ := os.Hostname()
		*name = h
	}
	fmt.Printf("Joining %s (%s) at %s\nManagement identity (TLS SPKI SHA-256): %s\n", inv.WSName, inv.WS, inv.API, inv.FP)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, d, err := s.Enroll(ctx, pos[0], client.EnrollOptions{DeviceName: *name, Platform: *platform, Token: os.Getenv("HCG_CONNECT_TOKEN")})
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled device %s as %s in %s.\n  device public key: %s\n  routes through VPN: %s\n  private DNS: %s for %s\nThe private key never left this device.\n",
		d.ID, d.Address, p.Workspace.Name, d.PublicKey, strings.Join(p.Routes.AllowedIPs, ", "), strings.Join(p.DNS.Servers, ", "), strings.Join(p.DNS.MatchDomains, ", "))
	return nil
}

func list([]string) error {
	s, err := openStore()
	if err != nil {
		return err
	}
	for _, ws := range s.Workspaces() {
		_, p, err := s.LoadProfile(ws)
		if err != nil {
			fmt.Printf("%-10s  (invalid: %v)\n", ws, err)
			continue
		}
		fmt.Printf("%-10s %-26s %s via %s  routes %s\n", ws, p.Workspace.Name, strings.Join(p.Interface.Addresses, ","), p.Gateway.Endpoint, strings.Join(p.Routes.AllowedIPs, ","))
	}
	return nil
}

func call(req contracts.HelperRequest) (contracts.HelperResponse, error) {
	r, err := client.Call(client.DefaultSocket(), req)
	if err != nil {
		return r, err
	}
	if !r.OK {
		return r, fmt.Errorf("%s (%s)", r.Error, r.Code)
	}
	return r, nil
}

func connect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	wsFlag := fs.String("workspace", "", "workspace")
	parse(fs, args)
	s, err := openStore()
	if err != nil {
		return err
	}
	ws, err := pickWorkspace(s, *wsFlag)
	if err != nil {
		return err
	}
	sp, _, err := s.LoadProfile(ws)
	if err != nil {
		return err
	}
	_, skey, err := s.SigningKey(ws)
	if err != nil {
		return err
	}
	k, err := s.PrivateKey(ws)
	if err != nil {
		return err
	}
	r, err := call(contracts.HelperRequest{Op: "connect", SignedProfile: &sp, SigningKey: skey, PrivateKey: k.Base64()})
	if err != nil {
		return err
	}
	printStatus(*r.Status)
	return nil
}

func disconnect([]string) error {
	r, err := call(contracts.HelperRequest{Op: "disconnect"})
	if err != nil {
		return err
	}
	printStatus(*r.Status)
	return nil
}

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	parse(fs, args)
	r, err := call(contracts.HelperRequest{Op: "status"})
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(r.Status, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	printStatus(*r.Status)
	return nil
}

func printStatus(st contracts.Status) {
	fmt.Printf("State:      %s\n", st.State)
	if st.Detail != "" {
		fmt.Printf("Detail:     %s\n", st.Detail)
	}
	if st.Workspace == nil {
		return
	}
	fmt.Printf("Workspace:  %s (%s)\n", st.Workspace.Name, st.Workspace.ID)
	fmt.Printf("Interface:  %s %s\n", st.Interface, strings.Join(st.Addresses, ", "))
	fmt.Printf("Gateway:    %s\n", st.Gateway.Endpoint)
	if st.LastHandshakeAt != nil {
		fmt.Printf("Handshake:  %s ago\n", time.Since(*st.LastHandshakeAt).Round(time.Second))
	}
	fmt.Printf("Traffic:    %d B received, %d B sent\n", st.RxBytes, st.TxBytes)
	fmt.Printf("VPN routes: %s (split tunnel: all other traffic uses your normal connection)\n", strings.Join(st.Routes, ", "))
	fmt.Printf("DNS:        %s for %s only\n", strings.Join(st.DNS.Servers, ", "), strings.Join(st.DNS.MatchDomains, ", "))
	if len(st.MailRoute.AllowedIPs) > 0 {
		fmt.Printf("Mail route: %s (active: %v)\n", strings.Join(st.MailRoute.AllowedIPs, ", "), st.MailRoute.Active)
	}
}

func diag(args []string) error {
	fs := flag.NewFlagSet("diag", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	parse(fs, args)
	r, err := call(contracts.HelperRequest{Op: "diagnose"})
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(r.Report, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	failed := false
	for _, c := range r.Report.Checks {
		fmt.Printf("[%-4s] %-24s %s\n", strings.ToUpper(c.Result), c.Title, c.Detail)
		failed = failed || c.Result == contracts.ResultFail
	}
	if failed {
		return errors.New("some checks failed")
	}
	return nil
}

func export(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	wsFlag := fs.String("workspace", "", "workspace")
	out := fs.String("out", "", "output file (.hcgvpn)")
	parse(fs, args)
	s, err := openStore()
	if err != nil {
		return err
	}
	ws, err := pickWorkspace(s, *wsFlag)
	if err != nil {
		return err
	}
	sp, _, err := s.LoadProfile(ws)
	if err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	b, _ := json.MarshalIndent(sp, "", "  ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("Exported the signed profile of %s to %s (signing key %s). It contains no private key.\n", ws, *out, sp.KeyID)
	return nil
}

func importCmd(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	sk := fs.String("signing-key", "", "trusted signing key (base64) when the workspace is not pinned yet")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: hcg-vpn import FILE")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	var sp contracts.SignedProfile
	if err := json.Unmarshal(b, &sp); err != nil {
		return fmt.Errorf("not a signed profile: %w", err)
	}
	if *sk != "" {
		pk, err := profile.ParseSigningKey(*sk)
		if err != nil {
			return err
		}
		if profile.KeyID(pk) != sp.KeyID {
			return errors.New("the profile was not signed by that key")
		}
		p, err := profile.Verify(sp, pk)
		if err != nil {
			return err
		}
		fmt.Printf("Signing key fingerprint %s — confirm it with your administrator.\n", sp.KeyID)
		if err := s.Pin(p.Workspace.ID, *sk, false); err != nil {
			return err
		}
	}
	p, err := s.SaveProfile(sp)
	if err != nil {
		return err
	}
	if k, err := s.PrivateKey(p.Workspace.ID); err != nil || k.Public().String() != p.Device.PublicKey {
		fmt.Println("Note: this device does not hold the private key this profile was issued for; it cannot connect with it. Enroll this device with its own invitation instead.")
	}
	fmt.Printf("Imported and verified the profile for %s (%s).\n", p.Workspace.Name, p.Workspace.ID)
	return nil
}

func forget(args []string) error {
	fs := flag.NewFlagSet("forget", flag.ExitOnError)
	wsFlag := fs.String("workspace", "", "workspace")
	parse(fs, args)
	if *wsFlag == "" {
		return errors.New("--workspace is required")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	if err := s.Forget(*wsFlag); err != nil {
		return err
	}
	fmt.Printf("Deleted this device's key, profile and pin for %s. Ask an administrator to revoke the device on the gateway as well.\n", *wsFlag)
	return nil
}

func serverCheck(args []string) error {
	fs := flag.NewFlagSet("server-check", flag.ExitOnError)
	addr := fs.String("address", "", "HCG Server device API ip:port (e.g. 10.20.0.10:7610)")
	fp := fs.String("fingerprint", "", "HCG Server fingerprint (as hcg-agent prints it)")
	asJSON := fs.Bool("json", false, "print JSON")
	parse(fs, args)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r := hcgserver.Probe(ctx, *addr, *fp)
	if *asJSON {
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("configured %v · reachable %v · identity verified %v · Device Link %v\n%s\n", r.Configured, r.Reachable, r.IdentityVerified, r.DeviceLink, r.Detail)
	}
	if !r.IdentityVerified || !r.DeviceLink {
		return errors.New("HCG Server is not verified working")
	}
	return nil
}

func mailStatus(args []string) error {
	fs := flag.NewFlagSet("mail-status", flag.ExitOnError)
	host := fs.String("host", "", "mail server host or IP")
	parse(fs, args)
	st, err := hcgmail.ReadStatus(client.DefaultStatusFile())
	if err != nil {
		return err
	}
	var addr netip.Addr
	if *host != "" {
		if a, err := netip.ParseAddr(*host); err == nil {
			addr = a
		} else if ips, err := net.LookupIP(*host); err == nil {
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					addr = netip.AddrFrom4([4]byte(v4))
					break
				}
			}
		}
	}
	b, _ := json.MarshalIndent(hcgmail.Evaluate(st, *host, addr), "", "  ")
	fmt.Println(string(b))
	return nil
}

func helper(args []string) error {
	fs := flag.NewFlagSet("helper", flag.ExitOnError)
	socket := fs.String("socket", client.DefaultSocket(), "control socket")
	group := fs.String("group", map[string]string{"darwin": "admin"}[runtime.GOOS], "group allowed to use the socket")
	statusFile := fs.String("status-file", client.DefaultStatusFile(), "status file for other apps")
	ifname := fs.String("interface", "", "interface name (Linux; macOS uses the next utun)")
	srv := fs.String("hcg-server", "", "HCG Server to verify in diagnostics: ip:port=fingerprint")
	uapi := fs.Bool("uapi", false, "expose the WireGuard control socket so `wg show` can inspect the tunnel")
	parse(fs, args)
	if *group == "" {
		*group = "hcg-vpn"
	}
	if os.Geteuid() != 0 {
		return errors.New("the helper must run as root (it creates the tunnel interface and routes)")
	}
	o := client.HelperOptions{Socket: *socket, SocketGroup: *group, StatusFile: *statusFile, Interface: *ifname,
		WG: wg.Userspace{UAPI: *uapi}, Logger: log.New(os.Stderr, "hcg-vpn-helper ", log.LstdFlags)}
	if *srv != "" {
		a, f, ok := strings.Cut(*srv, "=")
		if !ok {
			return errors.New("--hcg-server must be ip:port=fingerprint")
		}
		o.HCGServer = &client.HCGServerTarget{Address: a, Fingerprint: f}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return client.NewHelper(o).Serve(ctx)
}
