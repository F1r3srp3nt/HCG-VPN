// Package hcgmail is the optional integration point for HCG Mail.
//
// HCG Mail keeps working without HCG VPN. When HCG VPN is installed, HCG Mail
// may read the client status file (docs/CONTRACTS.md, hcg.vpn.status/1) to
// show whether the VPN is connected and whether a mail server is reached
// through an administrator-approved mail route. HCG VPN never inspects,
// proxies or terminates mail traffic: TLS stays end to end between HCG Mail
// and the mail server, with normal certificate validation.
package hcgmail

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
)

// View is what HCG Mail needs to show.
type View struct {
	Format        string `json:"format"`
	VPNInstalled  bool   `json:"vpnInstalled"`
	Connected     bool   `json:"connected"`
	Workspace     string `json:"workspace,omitempty"`
	Host          string `json:"host,omitempty"`
	Address       string `json:"address,omitempty"`
	ViaMailRoute  bool   `json:"viaApprovedMailRoute"`
	ViaVPN        bool   `json:"viaVpn"`
	Explanation   string `json:"explanation"`
	TLSUnaffected bool   `json:"tlsUnaffected"`
}

// ReadStatus reads the status file; a missing file means "not installed".
func ReadStatus(path string) (*contracts.Status, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var s contracts.Status
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.Format != contracts.FormatStatus {
		return nil, fmt.Errorf("unsupported status format %q", s.Format)
	}
	return &s, nil
}

func inAny(a netip.Addr, cidrs []string) bool {
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// Evaluate explains how traffic to a mail server address is routed.
func Evaluate(s *contracts.Status, host string, addr netip.Addr) View {
	v := View{Format: "hcg.vpn.mail-view/1", Host: host, TLSUnaffected: true}
	if addr.IsValid() {
		v.Address = addr.String()
	}
	if s == nil {
		v.Explanation = "HCG VPN is not installed or not running; HCG Mail connects directly, as it always does."
		return v
	}
	v.VPNInstalled = true
	v.Connected = s.State == contracts.StateConnected
	if s.Workspace != nil {
		v.Workspace = s.Workspace.ID
	}
	switch {
	case !v.Connected:
		v.Explanation = "HCG VPN is not connected; HCG Mail connects directly."
	case addr.IsValid() && inAny(addr, s.MailRoute.AllowedIPs):
		v.ViaMailRoute, v.ViaVPN = true, true
		v.Explanation = "This mail server is reached through the administrator-approved VPN mail route. TLS and certificate checks are unchanged."
	case addr.IsValid() && inAny(addr, s.Routes):
		v.ViaVPN = true
		v.Explanation = "This address is inside the VPN's private routes but is not an approved mail route."
	default:
		v.Explanation = "This mail server is not routed through the VPN (split tunnel); HCG Mail connects directly."
	}
	return v
}
