package profile

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

func sample(t *testing.T) contracts.Profile {
	gw, _ := wgkey.Generate()
	d, _ := wgkey.Generate()
	return contracts.Profile{Format: contracts.FormatProfile, Product: "hcg.vpn", ProfileID: "prf_1",
		Workspace: contracts.Ref{ID: "unimatch", Name: "U"}, Device: contracts.ProfileDevice{ID: "dev_1", PublicKey: d.Public().String()},
		Interface: contracts.ProfileInterface{Addresses: []string{"10.62.0.2/32"}, MTU: 1420},
		DNS:       contracts.DNS{Servers: []string{"10.62.0.1"}, MatchDomains: []string{"unimatch.hcg-vpn.internal"}},
		Gateway:   contracts.ProfileGateway{PublicKey: gw.Public().String(), Endpoint: "198.51.100.1:51822", PersistentKeepalive: 25},
		Routes:    contracts.Routes{Mode: "split", AllowedIPs: []string{"10.62.0.1/32", "10.30.0.0/24"}},
		MailRoute: contracts.MailRoute{AllowedIPs: []string{"10.30.0.10/32"}}}
}

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, err := Sign(sample(t), priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(sp, pub); err != nil {
		t.Fatal(err)
	}
	// Tampered payload.
	raw, _ := b64url.DecodeString(sp.Payload)
	bad := sp
	bad.Payload = b64url.EncodeToString([]byte(strings.Replace(string(raw), "10.30.0.0/24", "10.20.0.0/24", 1)))
	if _, err := Verify(bad, pub); err == nil {
		t.Fatal("tampered payload accepted")
	}
	// Wrong key.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(sp, other); err == nil {
		t.Fatal("wrong key accepted")
	}
	// Signature from another key under the trusted key ID.
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	sp2, _ := Sign(sample(t), priv2)
	sp2.KeyID = sp.KeyID
	if _, err := Verify(sp2, pub); err == nil {
		t.Fatal("foreign signature accepted")
	}
}

func TestValidateRefusesFullTunnelAndBadRoutes(t *testing.T) {
	for _, mut := range []func(*contracts.Profile){
		func(p *contracts.Profile) { p.Routes.AllowedIPs = append(p.Routes.AllowedIPs, "0.0.0.0/0") },
		func(p *contracts.Profile) { p.Routes.AllowedIPs = []string{"::/0"} },
		func(p *contracts.Profile) { p.Routes.Mode = "full" },
		func(p *contracts.Profile) { p.MailRoute.AllowedIPs = []string{"10.99.0.1/32"} },
		func(p *contracts.Profile) { p.Gateway.PublicKey = "" },
		func(p *contracts.Profile) { p.DNS.Servers = []string{"dns.example"} },
		func(p *contracts.Profile) { p.Interface.Addresses = nil },
	} {
		p := sample(t)
		mut(&p)
		if err := Validate(p); err == nil {
			t.Errorf("accepted invalid profile %+v", p.Routes)
		}
	}
}

func TestInvitation(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	inv := contracts.Invitation{V: 1, API: "https://198.51.100.1:7443", Code: "AAAA-BBBB-CCCC-DDDD", FP: strings.Repeat("a", 64), WS: "unimatch", Exp: now.Add(time.Minute)}
	s, _ := EncodeInvitation(inv)
	if _, err := ParseInvitation(s, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseInvitation(s, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired invitation accepted")
	}
	for _, mut := range []func(*contracts.Invitation){
		func(i *contracts.Invitation) { i.V = 2 },
		func(i *contracts.Invitation) { i.API = "http://198.51.100.1:7443" },
		func(i *contracts.Invitation) { i.FP = "abc" },
		func(i *contracts.Invitation) { i.Code = "" },
	} {
		i := inv
		mut(&i)
		s, _ := EncodeInvitation(i)
		if _, err := ParseInvitation(s, now); err == nil {
			t.Errorf("accepted %+v", i)
		}
	}
	if _, err := ParseInvitation("hcgvpn2:xyz", now); err == nil {
		t.Fatal("wrong prefix accepted")
	}
}

// The shared fixtures are verified by the Go and the Swift test suites.
func TestSharedFixtures(t *testing.T) {
	dir := "../../testdata/contracts/"
	kb, err := os.ReadFile(dir + "signing-key.txt")
	if err != nil {
		t.Skip("fixtures not generated")
	}
	key, err := ParseSigningKey(string(kb))
	if err != nil {
		t.Fatal(err)
	}
	var sp contracts.SignedProfile
	b, _ := os.ReadFile(dir + "signed-profile.json")
	if err := json.Unmarshal(b, &sp); err != nil {
		t.Fatal(err)
	}
	p, err := Verify(sp, key)
	if err != nil {
		t.Fatal(err)
	}
	if p.Workspace.ID != "unimatch" {
		t.Fatal(p.Workspace)
	}
	ib, _ := os.ReadFile(dir + "invitation.txt")
	if _, err := ParseInvitation(string(ib), time.Now()); err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(key) != strings.TrimSpace(string(kb)) {
		t.Fatal("key encoding")
	}
}
