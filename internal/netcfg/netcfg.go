// Package netcfg configures addresses, routes and split DNS for tunnel
// interfaces using each platform's standard tools (Linux: ip, resolvectl;
// macOS: ifconfig, route, /etc/resolver). Every change is recorded so it
// can be undone exactly.
package netcfg

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// Config is what a tunnel interface needs.
type Config struct {
	Interface string
	MTU       int
	Addresses []netip.Prefix
	Routes    []netip.Prefix // only these destinations use the tunnel
	DNS       []netip.Addr
	Domains   []string // split DNS: only these domains go to DNS
}

// Result describes what was applied.
type Result struct {
	DNSApplied bool
	DNSDetail  string
}

// Runner executes commands (replaceable in tests).
type Runner func(name string, args ...string) (string, error)

// Exec runs a real command.
func Exec(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Marker identifies files written by HCG VPN.
const Marker = "# managed by HCG VPN (hcg.vpn) - removed on disconnect"
