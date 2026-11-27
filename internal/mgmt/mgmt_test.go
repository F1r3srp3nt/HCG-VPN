package mgmt

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/client"
	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/firewall"
	"github.com/f1r3srp3nt/hcg-vpn/internal/gateway"
	"github.com/f1r3srp3nt/hcg-vpn/internal/identity"
	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
	"github.com/f1r3srp3nt/hcg-vpn/internal/secretfile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/store"
	"github.com/f1r3srp3nt/hcg-vpn/internal/uem"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wg"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

// fakeWG records configurations instead of creating interfaces.
type fakeWG struct {
	mu   sync.Mutex
	devs map[string]*fakeDev
}

type fakeDev struct {
	name string
	cfg  wg.DeviceConfig
}

func (f *fakeWG) Name() string { return "fake" }
func (f *fakeWG) Open(name string, _ int) (wg.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := &fakeDev{name: name}
	f.devs[name] = d
	return d, nil
}
func (d *fakeDev) Name() string                      { return d.name }
func (d *fakeDev) Configure(c wg.DeviceConfig) error { d.cfg = c; return nil }
func (d *fakeDev) Close() error                      { return nil }
func (d *fakeDev) Stats() (wg.DeviceStats, error) {
	st := wg.DeviceStats{ListenPort: d.cfg.ListenPort}
	for _, p := range d.cfg.Peers {
		st.Peers = append(st.Peers, wg.PeerStats{PublicKey: p.PublicKey})
	}
	return st, nil
}

type env struct {
	srv    *Server
	ts     *httptest.Server
	wg     *fakeWG
	keys   *Keys
	now    time.Time
	mu     sync.Mutex
	client *http.Client
}

func (e *env) clock() time.Time        { e.mu.Lock(); defer e.mu.Unlock(); return e.now }
func (e *env) advance(d time.Duration) { e.mu.Lock(); e.now = e.now.Add(d); e.mu.Unlock() }

func newEnv(t *testing.T) *env {
	t.Helper()
	b, _ := os.ReadFile("../../deploy/test/gateway.test.json")
	var cfg model.Config
	if err := json.Unmarshal([]byte(strings.Replace(string(b), "@HCG_SERVER_FINGERPRINT@", strings.Repeat("ab", 32), 1)), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg = cfg.WithDefaults()
	cfg.HCGServer = nil
	dir := t.TempDir()
	sec, err := secretfile.Open(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := LoadOrCreateKeys(sec, cfg)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{wg: &fakeWG{devs: map[string]*fakeDev{}}, keys: keys, now: time.Now().UTC()}
	logger := log.New(io.Discard, "", 0)
	gw := gateway.New(gateway.Options{Config: cfg, Secrets: sec, Store: st, WG: e.wg, Firewall: firewall.None{}, Logger: logger, Now: e.clock,
		Run:              func(string, ...string) (string, error) { return "", nil },
		EnsureForwarding: func() error { return nil },
		DNSAddr:          func(model.WorkspaceConfig) string { return "127.0.0.1:0" }})
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Stop)
	e.srv = &Server{Config: cfg, Store: st, Gateway: gw, Auth: identity.NewLocalAdmin(keys.AdminToken), Trust: uem.NotConfigured{}, Keys: keys, Logger: logger, Now: e.clock}
	e.ts = httptest.NewUnstartedServer(e.srv.Handler())
	e.ts.TLS = e.srv.TLSConfig()
	e.ts.StartTLS()
	t.Cleanup(e.ts.Close)
	e.srv.Config.ManagementURL = e.ts.URL
	e.client = client.PinnedHTTPClient(keys.TLSFingerprint)
	return e
}

func (e *env) do(t *testing.T, method, path, token string, in, out any) int {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (e *env) invite(t *testing.T, ws, subject string) string {
	var r contracts.InvitationCreateResponse
	if c := e.do(t, "POST", "/v1/admin/workspaces/"+ws+"/invitations", e.keys.AdminToken, contracts.InvitationCreateRequest{Subject: subject}, &r); c != 201 {
		t.Fatalf("invite: %d", c)
	}
	return r.Invitation
}

func (e *env) peers(ws string) int {
	e.wg.mu.Lock()
	defer e.wg.mu.Unlock()
	return len(e.wg.devs["hcgv-"+ws].cfg.Peers)
}

func TestEnrollRevokeAndRemove(t *testing.T) {
	e := newEnv(t)
	inv := e.invite(t, "unimatch", "Bob@Unimatch.test")
	cs, err := client.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, dev, err := cs.Enroll(context.Background(), inv, client.EnrollOptions{DeviceName: "bob-mac", Platform: "macos", Now: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	if dev.Subject != "bob@unimatch.test" || dev.Address != "10.62.0.2" || p.Routes.AllowedIPs[1] != "10.30.0.10/32" {
		t.Fatalf("%+v %+v", dev, p.Routes)
	}
	if e.peers("unimatch") != 1 || e.peers("hcg-int") != 0 {
		t.Fatal("peer not added to the right workspace only")
	}
	// The private key stays on the device; the gateway only knows the public key.
	k, _ := cs.PrivateKey("unimatch")
	if k.Public().String() != dev.PublicKey {
		t.Fatal("key mismatch")
	}
	// Reuse of the invitation is refused.
	var er contracts.Error
	other, _ := wgkey.Generate()
	code := e.inviteCode(t, inv)
	if c := e.do(t, "POST", "/v1/enroll", "", contracts.EnrollRequest{Code: code, PublicKey: other.Public().String(), DeviceName: "x", Platform: "linux"}, &er); c != 403 || er.Code != "invitation_used" {
		t.Fatalf("reuse: %d %+v", c, er)
	}
	// Revoke: peer removed immediately; revoked key cannot enroll again.
	var rr struct{ Device contracts.Device }
	if c := e.do(t, "POST", "/v1/admin/devices/"+dev.ID+"/revoke", e.keys.AdminToken, map[string]string{"reason": "lost"}, &rr); c != 200 || rr.Device.Status != "revoked" {
		t.Fatalf("revoke %d %+v", c, rr)
	}
	if e.peers("unimatch") != 0 {
		t.Fatal("revoked peer still configured")
	}
	inv2 := e.invite(t, "unimatch", "bob@unimatch.test")
	if c := e.do(t, "POST", "/v1/enroll", "", contracts.EnrollRequest{Code: e.inviteCode(t, inv2), PublicKey: dev.PublicKey, DeviceName: "x", Platform: "linux"}, &er); c != 409 || er.Code != "device_revoked" {
		t.Fatalf("revoked key re-enroll: %d %+v", c, er)
	}
	// Member removal revokes every device and voids pending invitations.
	inv3 := e.invite(t, "unimatch", "carol@unimatch.test")
	cs2, _ := client.OpenStore(t.TempDir())
	if _, _, err := cs2.Enroll(context.Background(), inv3, client.EnrollOptions{DeviceName: "carol", Platform: "linux", Now: e.clock}); err != nil {
		t.Fatal(err)
	}
	pending := e.invite(t, "unimatch", "carol@unimatch.test")
	var rm map[string][]string
	if c := e.do(t, "POST", "/v1/admin/workspaces/unimatch/members/carol@unimatch.test/remove", e.keys.AdminToken, nil, &rm); c != 200 || len(rm["revokedDevices"]) != 1 {
		t.Fatalf("remove: %d %v", c, rm)
	}
	n, _ := wgkey.Generate()
	if c := e.do(t, "POST", "/v1/enroll", "", contracts.EnrollRequest{Code: e.inviteCode(t, pending), PublicKey: n.Public().String(), DeviceName: "x", Platform: "linux"}, &er); c != 403 {
		t.Fatalf("pending invitation after removal: %d %+v", c, er)
	}
}

func (e *env) inviteCode(t *testing.T, inv string) string {
	t.Helper()
	b, _ := json.Marshal(nil)
	_ = b
	var i contracts.Invitation
	raw := strings.TrimPrefix(inv, contracts.InvitationPrefix)
	dec, err := base64URL(raw)
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(dec, &i)
	return i.Code
}

func TestExpiryWrongPinAuthAndRateLimit(t *testing.T) {
	e := newEnv(t)
	inv := e.invite(t, "hcg-int", "alice@hcg.test")
	e.advance(16 * time.Minute)
	k, _ := wgkey.Generate()
	var er contracts.Error
	if c := e.do(t, "POST", "/v1/enroll", "", contracts.EnrollRequest{Code: e.inviteCode(t, inv), PublicKey: k.Public().String(), DeviceName: "x", Platform: "linux"}, &er); c != 403 || er.Code != "invitation_expired" {
		t.Fatalf("expired: %d %+v", c, er)
	}
	// A client pinned to another fingerprint refuses the server.
	bad := client.PinnedHTTPClient(strings.Repeat("0", 64))
	if _, err := bad.Get(e.ts.URL + "/v1/health"); err == nil || !strings.Contains(err.Error(), "identity does not match") {
		t.Fatalf("wrong pin accepted: %v", err)
	}
	// Admin API needs the token.
	if c := e.do(t, "GET", "/v1/admin/workspaces", "", nil, nil); c != 401 {
		t.Fatal(c)
	}
	if c := e.do(t, "GET", "/v1/admin/workspaces", "wrong", nil, nil); c != 401 {
		t.Fatal(c)
	}
	// Guessing invitation codes is rate limited.
	var last int
	for i := 0; i < MaxFailures+1; i++ {
		last = e.do(t, "POST", "/v1/enroll", "", contracts.EnrollRequest{Code: "AAAA-BBBB-CCCC-DDDD", PublicKey: k.Public().String(), DeviceName: "x", Platform: "linux"}, nil)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("not rate limited: %d", last)
	}
}

func TestAuditHasNoSecrets(t *testing.T) {
	e := newEnv(t)
	inv := e.invite(t, "hcg-int", "alice@hcg.test")
	cs, _ := client.OpenStore(t.TempDir())
	if _, _, err := cs.Enroll(context.Background(), inv, client.EnrollOptions{DeviceName: "a", Platform: "linux", Now: e.clock}); err != nil {
		t.Fatal(err)
	}
	var a map[string][]contracts.AuditEvent
	e.do(t, "GET", "/v1/admin/audit", e.keys.AdminToken, nil, &a)
	b, _ := json.Marshal(a)
	k, _ := cs.PrivateKey("hcg-int")
	for _, secret := range []string{e.inviteCode(t, inv), k.Base64(), e.keys.AdminToken} {
		if strings.Contains(string(b), secret) {
			t.Fatal("audit log contains a secret")
		}
	}
	if len(a["events"]) < 2 {
		t.Fatal("audit events missing")
	}
}
