// Package firewall renders and applies the gateway's server-side isolation
// policy. It is the enforcement point for organization isolation: whatever a
// client puts in its own WireGuard configuration, the gateway forwards only
//
//   - from the addresses of active devices of a workspace,
//   - to the resources (prefix, protocol, ports) granted to that workspace,
//   - and replies to those connections.
//
// Everything else arriving on a workspace interface is dropped and counted.
// Cross-workspace traffic is impossible by construction: no resource may
// overlap a workspace device subnet (model.Validate), and traffic towards a
// workspace interface is accepted only as a reply (or between peers of the
// same workspace when that workspace allows peer-to-peer).
//
// Rules live in their own table (inet hcg_vpn) and only match HCG VPN
// interfaces, so unrelated traffic on the gateway host is untouched.
package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"

	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
)

// TableName is the nftables table owned by HCG VPN.
const TableName = "hcg_vpn"

// Backend applies a rendered policy.
type Backend interface {
	Name() string
	Apply(ruleset string) error
	Loaded() (bool, error)
	Remove() error
}

// Input is everything the policy depends on.
type Input struct {
	Config  model.Config
	Devices map[string][]netip.Addr // workspace ID -> active device addresses
}

func ident(id string) string { return strings.ReplaceAll(id, "-", "_") }

func portList(ports []int) string {
	if len(ports) == 1 {
		return fmt.Sprint(ports[0])
	}
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = fmt.Sprint(p)
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// Render produces the complete nftables ruleset (deterministic).
func Render(in Input) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table inet %s {", TableName)
	for _, ws := range in.Config.Workspaces {
		addrs := append([]netip.Addr(nil), in.Devices[ws.ID]...)
		sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
		w("\tset dev_%s {", ident(ws.ID))
		w("\t\ttype ipv4_addr")
		if len(addrs) > 0 {
			s := make([]string, len(addrs))
			for i, a := range addrs {
				s[i] = a.String()
			}
			w("\t\telements = { %s }", strings.Join(s, ", "))
		}
		w("\t}")
	}
	w("\tchain input {")
	w("\t\ttype filter hook input priority filter; policy accept;")
	for _, ws := range in.Config.Workspaces {
		w("\t\tiifname %q jump in_%s", ws.Interface(), ident(ws.ID))
	}
	w("\t}")
	w("\tchain forward {")
	w("\t\ttype filter hook forward priority filter; policy accept;")
	for _, ws := range in.Config.Workspaces {
		w("\t\tiifname %q jump from_%s", ws.Interface(), ident(ws.ID))
		w("\t\toifname %q jump to_%s", ws.Interface(), ident(ws.ID))
	}
	if !in.Config.Firewall.AllowOtherForwarding {
		w("\t\t# dedicated gateway: nothing else is forwarded")
		w("\t\tct state established,related accept")
		w("\t\tcounter drop")
	}
	w("\t}")
	for _, ws := range in.Config.Workspaces {
		id := ident(ws.ID)
		gw := ws.GatewayAddr()
		// Traffic to the gateway itself: only DNS and ping on the workspace address.
		w("\tchain in_%s {", id)
		w("\t\tct state established,related accept")
		w("\t\tip saddr != @dev_%s counter drop", id)
		w("\t\tip daddr %s udp dport 53 accept", gw)
		w("\t\tip daddr %s tcp dport 53 accept", gw)
		w("\t\tip daddr %s icmp type echo-request accept", gw)
		w("\t\tcounter drop")
		w("\t}")
		// Traffic from devices through the gateway.
		w("\tchain from_%s {", id)
		w("\t\tip saddr != @dev_%s counter drop", id)
		w("\t\tct state established,related accept")
		if ws.AllowPeerToPeer {
			w("\t\toifname %q ip daddr @dev_%s accept", ws.Interface(), id)
		}
		for _, r := range in.Config.ResourcesOf(ws) {
			dst := netip.MustParsePrefix(r.CIDR).Masked()
			w("\t\t# resource %s (%s, %s)", r.Name, r.Purpose, r.Classification)
			switch r.Protocol {
			case "tcp", "udp":
				w("\t\tip daddr %s %s dport %s accept", dst, r.Protocol, portList(r.Ports))
			case "icmp":
				w("\t\tip daddr %s icmp type echo-request accept", dst)
			case "any":
				w("\t\tip daddr %s accept", dst)
			}
		}
		w("\t\tcounter drop")
		w("\t}")
		// Traffic towards devices: replies only (plus same-workspace peers if allowed).
		w("\tchain to_%s {", id)
		w("\t\tct state established,related accept")
		if ws.AllowPeerToPeer {
			w("\t\tiifname %q ip saddr @dev_%s accept", ws.Interface(), id)
		}
		w("\t\tcounter drop")
		w("\t}")
	}
	w("\tchain postrouting {")
	w("\t\ttype nat hook postrouting priority srcnat; policy accept;")
	for _, ws := range in.Config.Workspaces {
		if ws.NAT == "masquerade" {
			w("\t\tip saddr %s oifname != %q masquerade", ws.Prefix(), ws.Interface())
		}
	}
	w("\t}")
	w("}")
	return b.String()
}

// Hash is the SHA-256 of a rendered ruleset.
func Hash(ruleset string) string {
	s := sha256.Sum256([]byte(ruleset))
	return hex.EncodeToString(s[:])
}

// NFT applies rulesets with the nft tool in one atomic transaction.
type NFT struct{ Path string }

// Name implements Backend.
func (n NFT) Name() string { return "nftables" }

func (n NFT) bin() string {
	if n.Path != "" {
		return n.Path
	}
	return "nft"
}

// Apply replaces the HCG VPN table atomically.
func (n NFT) Apply(ruleset string) error {
	script := fmt.Sprintf("table inet %s\ndelete table inet %s\n%s", TableName, TableName, ruleset)
	cmd := exec.Command(n.bin(), "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Loaded reports whether the table is present.
func (n NFT) Loaded() (bool, error) {
	err := exec.Command(n.bin(), "list", "table", "inet", TableName).Run()
	if err != nil {
		if _, ok := err.(*exec.ExitError); ok {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Remove deletes the table.
func (n NFT) Remove() error {
	ok, err := n.Loaded()
	if err != nil || !ok {
		return err
	}
	if out, err := exec.Command(n.bin(), "delete", "table", "inet", TableName).CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// None is the TEST-only backend that enforces nothing. It is refused in
// production by model.Validate and reported as a problem in gateway health.
type None struct{}

// Name implements Backend.
func (None) Name() string { return "none" }

// Apply implements Backend.
func (None) Apply(string) error { return nil }

// Loaded implements Backend.
func (None) Loaded() (bool, error) { return false, nil }

// Remove implements Backend.
func (None) Remove() error { return nil }
