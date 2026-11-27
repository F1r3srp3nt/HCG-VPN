// Command contractfixtures writes the shared wire-format fixtures in
// testdata/contracts/ that both the Go and the Swift test suites verify.
// The Ed25519 signing key is generated in memory and discarded: only its
// public half is written, so no private key is ever committed.
//
//	go run ./tests/contractfixtures
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/profile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/version"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func write(dir, name string, v any) {
	var b []byte
	switch x := v.(type) {
	case string:
		b = []byte(x + "\n")
	default:
		var err error
		b, err = json.MarshalIndent(v, "", "  ")
		must(err)
		b = append(b, '\n')
	}
	must(os.WriteFile(filepath.Join(dir, name), b, 0o644))
}

func main() {
	dir := "testdata/contracts"
	must(os.MkdirAll(dir, 0o755))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	gw, _ := wgkey.Generate()
	devKey, _ := wgkey.Generate()
	issued := time.Date(2026, 11, 27, 12, 1, 0, 0, time.UTC)
	fp := "6c9a7bd5e0b84c1f9e3d2a1b0c4f5e6d7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d"
	p := contracts.Profile{
		Format: contracts.FormatProfile, Product: version.ProductID, ProfileID: "prf_0d1e2f3a4b5c6d7e", IssuedAt: issued,
		Workspace:  contracts.Ref{ID: "unimatch", Name: "Unimatch Collaborators"},
		Device:     contracts.ProfileDevice{ID: "dev_5b0c2f9e1a7d4c33", Name: "Fixture MacBook", PublicKey: devKey.Public().String()},
		Interface:  contracts.ProfileInterface{Addresses: []string{"10.62.0.2/32"}, MTU: 1420},
		DNS:        contracts.DNS{Servers: []string{"10.62.0.1"}, MatchDomains: []string{"unimatch.hcg-vpn.internal"}},
		Gateway:    contracts.ProfileGateway{ID: "gw-test-1", PublicKey: gw.Public().String(), Endpoint: "198.51.100.1:51822", PersistentKeepalive: 25},
		Routes:     contracts.Routes{Mode: "split", AllowedIPs: []string{"10.62.0.1/32", "10.30.0.10/32"}},
		MailRoute:  contracts.MailRoute{AllowedIPs: []string{}},
		Management: contracts.Management{API: "https://198.51.100.1:7443", TLSFingerprint: fp},
	}
	sp, err := profile.Sign(p, priv)
	must(err)
	write(dir, "signed-profile.json", sp)
	write(dir, "signing-key.txt", profile.EncodeSigningKey(pub))
	inv, err := profile.EncodeInvitation(contracts.Invitation{V: 1, API: "https://198.51.100.1:7443", Code: "Q7RM-4KXP-9TDA-H2WC",
		FP: fp, WS: "unimatch", WSName: "Unimatch Collaborators", Exp: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)})
	must(err)
	write(dir, "invitation.txt", inv)
	hs := issued.Add(70 * time.Second)
	write(dir, "status.json", contracts.Status{Format: contracts.FormatStatus, Product: version.ProductID, Version: version.Version,
		State: contracts.StateConnected, Workspace: &contracts.Ref{ID: "unimatch", Name: "Unimatch Collaborators"},
		DeviceID: p.Device.ID, Interface: "utun7", Addresses: p.Interface.Addresses,
		Gateway: &contracts.StatusGateway{Endpoint: p.Gateway.Endpoint, PublicKey: p.Gateway.PublicKey}, LastHandshakeAt: &hs,
		RxBytes: 1234, TxBytes: 5678, Routes: p.Routes.AllowedIPs, DNS: p.DNS,
		MailRoute: contracts.MailRouteStatus{Active: false, AllowedIPs: []string{}}, UpdatedAt: hs.Add(time.Second)})
	write(dir, "diagnostics.json", contracts.DiagnosticsReport{Format: contracts.FormatDiagnostics, GeneratedAt: hs.Add(2 * time.Second),
		Checks: []contracts.Check{
			{ID: "profile.signature", Title: "Profile signature", Result: contracts.ResultPass, Detail: "verified"},
			{ID: "tunnel.handshake", Title: "Gateway handshake", Result: contracts.ResultPass, Detail: "last handshake 12s ago"},
			{ID: "dns.match", Title: "Private DNS", Result: contracts.ResultWarn, Detail: "split DNS not applied"},
			{ID: "hcg-server.identity", Title: "HCG Server", Result: contracts.ResultSkip, Detail: "not configured"},
		}})
	log.Printf("wrote fixtures to %s (signing key id %s; private half discarded)", dir, sp.KeyID)
}
