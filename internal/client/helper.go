package client

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/dnsserver"
	"github.com/f1r3srp3nt/hcg-vpn/internal/hcgserver"
	"github.com/f1r3srp3nt/hcg-vpn/internal/netcfg"
	"github.com/f1r3srp3nt/hcg-vpn/internal/profile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/version"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wg"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

func spki(c *x509.Certificate) string {
	s := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(s[:])
}

func decodeB64URL(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// DefaultSocket is the helper control socket.
func DefaultSocket() string {
	if v := os.Getenv("HCG_VPN_SOCKET"); v != "" {
		return v
	}
	if runtime.GOOS == "darwin" {
		return "/var/run/hcg-vpn/helper.sock"
	}
	return "/run/hcg-vpn/helper.sock"
}

// DefaultStatusFile is where the status is published for other apps.
func DefaultStatusFile() string {
	if v := os.Getenv("HCG_VPN_STATUS_FILE"); v != "" {
		return v
	}
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/HCG VPN/status.json"
	}
	return "/run/hcg-vpn/status.json"
}

// HelperOptions configures the helper daemon.
type HelperOptions struct {
	Socket      string
	SocketGroup string // group allowed to use the socket (admin / hcg-vpn)
	StatusFile  string
	Interface   string // Linux interface name; macOS always uses the next utun
	WG          wg.Backend
	Run         netcfg.Runner
	Logger      *log.Logger
	HCGServer   *HCGServerTarget // optional identity check in diagnostics
	Now         func() time.Time
}

// HCGServerTarget is an HCG Server to verify in diagnostics.
type HCGServerTarget struct {
	Address     string
	Fingerprint string
}

type tunnel struct {
	sp      contracts.SignedProfile
	p       contracts.Profile
	dev     wg.Device
	net     netcfg.Config
	res     netcfg.Result
	gwPub   wgkey.PublicKey
	started time.Time
}

// Helper owns the tunnel. It runs as root (TUN devices and routes need it).
type Helper struct {
	o   HelperOptions
	mu  sync.Mutex
	cur *tunnel
	ln  net.Listener
}

// NewHelper returns a helper.
func NewHelper(o HelperOptions) *Helper {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = log.Default()
	}
	if o.Run == nil {
		o.Run = netcfg.Exec
	}
	if o.WG == nil {
		o.WG = wg.Userspace{}
	}
	if o.Interface == "" {
		o.Interface = "hcgvpn0"
		if runtime.GOOS == "darwin" {
			o.Interface = "utun"
		}
	}
	return &Helper{o: o}
}

// Serve listens on the control socket until ctx ends, then disconnects.
func (h *Helper) Serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(h.o.Socket), 0o755); err != nil {
		return err
	}
	_ = os.Remove(h.o.Socket)
	ln, err := net.Listen("unix", h.o.Socket)
	if err != nil {
		return err
	}
	h.ln = ln
	if err := os.Chmod(h.o.Socket, 0o660); err != nil {
		return err
	}
	if h.o.SocketGroup != "" {
		if g, err := user.LookupGroup(h.o.SocketGroup); err == nil {
			gid, _ := strconv.Atoi(g.Gid)
			_ = os.Chown(h.o.Socket, 0, gid)
		} else {
			h.o.Logger.Printf("socket group %q not found; only root can use the helper", h.o.SocketGroup)
		}
	}
	h.writeStatus()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				h.writeStatus()
			}
		}
	}()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	h.o.Logger.Printf("helper listening on %s", h.o.Socket)
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		go h.handle(c)
	}
	h.disconnect()
	h.writeStatus()
	_ = os.Remove(h.o.Socket)
	return nil
}

func (h *Helper) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	r := bufio.NewReader(c)
	line, err := r.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req contracts.HelperRequest
	var resp contracts.HelperResponse
	if err := json.Unmarshal(line, &req); err != nil {
		resp = contracts.HelperResponse{Error: "the request is not valid JSON", Code: "invalid_request"}
	} else {
		resp = h.Do(req)
	}
	b, _ := json.Marshal(resp)
	_, _ = c.Write(append(b, '\n'))
}

// Do executes one request.
func (h *Helper) Do(req contracts.HelperRequest) contracts.HelperResponse {
	switch req.Op {
	case "status":
		st := h.Status()
		return contracts.HelperResponse{OK: true, Status: &st}
	case "connect":
		if err := h.connect(req); err != nil {
			h.o.Logger.Printf("connect failed: %v", err)
			st := h.Status()
			return contracts.HelperResponse{Error: err.Error(), Code: "connect_failed", Status: &st}
		}
		h.writeStatus()
		st := h.Status()
		return contracts.HelperResponse{OK: true, Status: &st}
	case "disconnect":
		h.disconnect()
		h.writeStatus()
		st := h.Status()
		return contracts.HelperResponse{OK: true, Status: &st}
	case "diagnose":
		rep := h.Diagnose(context.Background())
		return contracts.HelperResponse{OK: true, Report: &rep}
	}
	return contracts.HelperResponse{Error: "unknown op", Code: "invalid_request"}
}

func (h *Helper) connect(req contracts.HelperRequest) error {
	if req.SignedProfile == nil {
		return errors.New("signedProfile is required")
	}
	sk, err := profile.ParseSigningKey(req.SigningKey)
	if err != nil {
		return err
	}
	p, err := profile.Verify(*req.SignedProfile, sk)
	if err != nil {
		return err
	}
	key, err := wgkey.ParsePrivate(req.PrivateKey)
	if err != nil {
		return errors.New("privateKey is not a valid WireGuard key")
	}
	req.PrivateKey = ""
	if key.Public().String() != p.Device.PublicKey {
		return errors.New("the private key does not belong to the device this profile was issued to")
	}
	gwPub, _ := wgkey.ParsePublic(p.Gateway.PublicKey)
	endpoint, err := resolveEndpoint(p.Gateway.Endpoint)
	if err != nil {
		return err
	}
	var addrs, routes []netip.Prefix
	for _, a := range p.Interface.Addresses {
		addrs = append(addrs, netip.MustParsePrefix(a))
	}
	for _, r := range p.Routes.AllowedIPs {
		routes = append(routes, netip.MustParsePrefix(r).Masked())
	}
	var dns []netip.Addr
	for _, d := range p.DNS.Servers {
		dns = append(dns, netip.MustParseAddr(d))
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	h.disconnectLocked()
	mtu := p.Interface.MTU
	if mtu == 0 {
		mtu = 1420
	}
	dev, err := h.o.WG.Open(h.o.Interface, mtu)
	if err != nil {
		return fmt.Errorf("create tunnel interface: %w", err)
	}
	cfg := wg.DeviceConfig{PrivateKey: key, Peers: []wg.PeerConfig{{PublicKey: gwPub, AllowedIPs: routes,
		Endpoint: endpoint, PersistentKeepalive: p.Gateway.PersistentKeepalive}}}
	if err := dev.Configure(cfg); err != nil {
		dev.Close()
		return err
	}
	nc := netcfg.Config{Interface: dev.Name(), MTU: mtu, Addresses: addrs, Routes: routes, DNS: dns, Domains: p.DNS.MatchDomains}
	res, err := netcfg.Apply(h.o.Run, nc)
	if err != nil {
		_ = netcfg.Remove(h.o.Run, nc)
		dev.Close()
		return err
	}
	h.cur = &tunnel{sp: *req.SignedProfile, p: p, dev: dev, net: nc, res: res, gwPub: gwPub, started: h.o.Now()}
	h.o.Logger.Printf("connected to workspace %s via %s (%s), routes %v", p.Workspace.ID, dev.Name(), p.Gateway.Endpoint, p.Routes.AllowedIPs)
	return nil
}

func resolveEndpoint(ep string) (string, error) {
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		return ap.String(), nil
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return "", err
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("cannot resolve gateway %s", host)
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return net.JoinHostPort(ip.String(), port), nil
		}
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

func (h *Helper) disconnect() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.disconnectLocked()
}

func (h *Helper) disconnectLocked() {
	if h.cur == nil {
		return
	}
	_ = netcfg.Remove(h.o.Run, h.cur.net)
	h.cur.dev.Close()
	h.o.Logger.Printf("disconnected from workspace %s", h.cur.p.Workspace.ID)
	h.cur = nil
}

// Status reports the connection.
func (h *Helper) Status() contracts.Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.o.Now().UTC()
	st := contracts.Status{Format: contracts.FormatStatus, Product: version.ProductID, Version: version.Version,
		State: contracts.StateDisconnected, Addresses: []string{}, Routes: []string{}, UpdatedAt: now,
		DNS: contracts.DNS{Servers: []string{}, MatchDomains: []string{}}, MailRoute: contracts.MailRouteStatus{AllowedIPs: []string{}}}
	t := h.cur
	if t == nil {
		return st
	}
	st.Workspace = &contracts.Ref{ID: t.p.Workspace.ID, Name: t.p.Workspace.Name}
	st.DeviceID = t.p.Device.ID
	st.Interface = t.dev.Name()
	st.Addresses = t.p.Interface.Addresses
	st.Gateway = &contracts.StatusGateway{Endpoint: t.p.Gateway.Endpoint, PublicKey: t.p.Gateway.PublicKey}
	st.Routes = t.p.Routes.AllowedIPs
	st.DNS = t.p.DNS
	st.State = contracts.StateConnecting
	stats, err := t.dev.Stats()
	if err != nil {
		st.State, st.Detail = contracts.StateError, err.Error()
		return st
	}
	for _, p := range stats.Peers {
		if p.PublicKey != t.gwPub {
			continue
		}
		st.RxBytes, st.TxBytes = p.RxBytes, p.TxBytes
		if !p.LastHandshake.IsZero() {
			hs := p.LastHandshake.UTC()
			st.LastHandshakeAt = &hs
			if now.Sub(hs) < contracts.HandshakeFreshness {
				st.State = contracts.StateConnected
			} else {
				st.State = contracts.StateDegraded
				st.Detail = "no recent handshake: the gateway may be unreachable, or this device may have been revoked"
			}
		}
	}
	if st.State == contracts.StateConnecting && now.Sub(t.started) > 30*time.Second {
		st.State = contracts.StateDegraded
		st.Detail = "no handshake with the gateway: it may be unreachable, or this device may have been revoked"
	}
	if !t.res.DNSApplied && t.res.DNSDetail != "" && st.Detail == "" {
		st.Detail = t.res.DNSDetail
	}
	st.MailRoute = contracts.MailRouteStatus{Active: st.State == contracts.StateConnected && len(t.p.MailRoute.AllowedIPs) > 0,
		AllowedIPs: t.p.MailRoute.AllowedIPs}
	return st
}

func (h *Helper) writeStatus() {
	if h.o.StatusFile == "" {
		return
	}
	b, _ := json.MarshalIndent(h.Status(), "", "  ")
	if err := writeFile(h.o.StatusFile, b, 0o644); err != nil {
		h.o.Logger.Printf("status file: %v", err)
	}
}

// Diagnose runs the connectivity checks.
func (h *Helper) Diagnose(ctx context.Context) contracts.DiagnosticsReport {
	rep := contracts.DiagnosticsReport{Format: contracts.FormatDiagnostics, GeneratedAt: h.o.Now().UTC()}
	add := func(id, title, result, detail string) {
		rep.Checks = append(rep.Checks, contracts.Check{ID: id, Title: title, Result: result, Detail: detail})
	}
	st := h.Status()
	h.mu.Lock()
	t := h.cur
	h.mu.Unlock()
	if t == nil {
		for _, c := range [][2]string{{"profile.signature", "Profile signature"}, {"tunnel.interface", "Tunnel interface"},
			{"tunnel.handshake", "Gateway handshake"}, {"gateway.endpoint", "Gateway endpoint"}, {"routes.split", "Split routing"},
			{"dns.match", "Private DNS"}, {"management.tls", "Management API identity"}} {
			add(c[0], c[1], contracts.ResultSkip, "not connected")
		}
		h.diagHCGServer(ctx, add)
		return rep
	}
	add("profile.signature", "Profile signature", contracts.ResultPass, "profile "+t.p.ProfileID+" verified with signing key "+t.sp.KeyID[:16]+"…")
	add("tunnel.interface", "Tunnel interface", contracts.ResultPass, t.dev.Name()+" "+strings.Join(t.p.Interface.Addresses, ", "))
	switch st.State {
	case contracts.StateConnected:
		add("tunnel.handshake", "Gateway handshake", contracts.ResultPass, "last handshake "+h.o.Now().Sub(*st.LastHandshakeAt).Round(time.Second).String()+" ago")
	case contracts.StateDegraded:
		add("tunnel.handshake", "Gateway handshake", contracts.ResultFail, st.Detail)
	default:
		add("tunnel.handshake", "Gateway handshake", contracts.ResultWarn, "waiting for the first handshake")
	}
	add("gateway.endpoint", "Gateway endpoint", contracts.ResultPass, t.p.Gateway.Endpoint+" (UDP)")

	// Split tunnel: private routes use the tunnel, everything else does not.
	var bad []string
	for _, r := range t.net.Routes {
		probeAddr := r.Addr()
		if r.Bits() < 31 {
			probeAddr = probeAddr.Next() // a host inside the prefix, not its network address
		}
		if ifc, _ := netcfg.RouteInterface(h.o.Run, probeAddr); ifc != t.dev.Name() {
			bad = append(bad, r.String()+" → "+orNone(ifc))
		}
	}
	probe := netip.MustParseAddr("192.0.2.123") // TEST-NET-1: never a workspace resource
	for _, r := range t.net.Routes {
		if r.Contains(probe) {
			probe = netip.MustParseAddr("198.51.100.123")
		}
	}
	other, _ := netcfg.RouteInterface(h.o.Run, probe)
	switch {
	case len(bad) > 0:
		add("routes.split", "Split routing", contracts.ResultFail, "private routes not using the tunnel: "+strings.Join(bad, "; "))
	case other == t.dev.Name():
		add("routes.split", "Split routing", contracts.ResultFail, "other traffic would use the VPN interface")
	default:
		add("routes.split", "Split routing", contracts.ResultPass, fmt.Sprintf("%d private routes use %s; other traffic uses %s", len(t.net.Routes), t.dev.Name(), orNone(other)))
	}
	// DNS: the workspace resolver answers gateway.<domain> through the tunnel.
	if len(t.p.DNS.Servers) > 0 && len(t.p.DNS.MatchDomains) > 0 {
		conn, err := net.DialTimeout("udp", net.JoinHostPort(t.p.DNS.Servers[0], "53"), 3*time.Second)
		if err != nil {
			add("dns.match", "Private DNS", contracts.ResultFail, err.Error())
		} else {
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			a, rc, err := dnsserver.Query(conn, "gateway."+t.p.DNS.MatchDomains[0])
			conn.Close()
			switch {
			case err != nil:
				add("dns.match", "Private DNS", contracts.ResultFail, "no answer from "+t.p.DNS.Servers[0]+": "+err.Error())
			case a.String() != t.p.DNS.Servers[0]:
				add("dns.match", "Private DNS", contracts.ResultFail, fmt.Sprintf("unexpected answer %v (%v)", a, rc))
			default:
				detail := "gateway." + t.p.DNS.MatchDomains[0] + " → " + a.String()
				if t.res.DNSDetail != "" {
					detail += "; " + t.res.DNSDetail
				}
				result := contracts.ResultPass
				if !t.res.DNSApplied {
					result = contracts.ResultWarn
				}
				add("dns.match", "Private DNS", result, detail)
			}
		}
	} else {
		add("dns.match", "Private DNS", contracts.ResultSkip, "the profile has no private DNS")
	}
	// Management API identity (pinned).
	if t.p.Management.API != "" {
		c := PinnedHTTPClient(t.p.Management.TLSFingerprint)
		c.Timeout = 5 * time.Second
		resp, err := c.Get(strings.TrimRight(t.p.Management.API, "/") + "/v1/health")
		if err != nil {
			add("management.tls", "Management API identity", contracts.ResultWarn, "not reachable: "+err.Error())
		} else {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				add("management.tls", "Management API identity", contracts.ResultPass, "pinned identity verified")
			} else {
				add("management.tls", "Management API identity", contracts.ResultWarn, "HTTP "+resp.Status)
			}
		}
	}
	h.diagHCGServer(ctx, add)
	return rep
}

func (h *Helper) diagHCGServer(ctx context.Context, add func(id, title, result, detail string)) {
	if h.o.HCGServer == nil {
		add("hcg-server.identity", "HCG Server", contracts.ResultSkip, "no HCG Server configured for diagnostics")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r := hcgserver.Probe(cctx, h.o.HCGServer.Address, h.o.HCGServer.Fingerprint)
	switch {
	case r.IdentityVerified && r.DeviceLink:
		add("hcg-server.identity", "HCG Server", contracts.ResultPass, r.Detail)
	case r.IdentityVerified:
		add("hcg-server.identity", "HCG Server", contracts.ResultWarn, r.Detail)
	default:
		add("hcg-server.identity", "HCG Server", contracts.ResultFail, r.Detail)
	}
}

func orNone(s string) string {
	if s == "" {
		return "(no route)"
	}
	return s
}

// Call sends one request to a helper socket.
func Call(socket string, req contracts.HelperRequest) (contracts.HelperResponse, error) {
	var resp contracts.HelperResponse
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return resp, fmt.Errorf("the HCG VPN helper is not running (%s): %w", socket, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return resp, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return resp, err
	}
	return resp, json.Unmarshal(line, &resp)
}
