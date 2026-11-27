package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// ResolverDir is macOS's per-domain resolver directory (resolver(5)).
var ResolverDir = "/etc/resolver"

// Apply configures a macOS utun interface.
func Apply(run Runner, c Config) (Result, error) {
	var r Result
	for _, a := range c.Addresses {
		if !a.Addr().Is4() {
			continue
		}
		ip := a.Addr().String()
		if _, err := run("ifconfig", c.Interface, "inet", ip, ip, "netmask", "255.255.255.255", "mtu", fmt.Sprint(c.MTU), "up"); err != nil {
			return r, err
		}
	}
	for _, p := range c.Routes {
		if _, err := run("route", "-q", "-n", "add", "-inet", p.Masked().String(), "-interface", c.Interface); err != nil {
			return r, err
		}
	}
	if len(c.DNS) > 0 && len(c.Domains) > 0 {
		if err := os.MkdirAll(ResolverDir, 0o755); err != nil {
			r.DNSDetail = "split DNS not applied: " + err.Error()
			return r, nil
		}
		var lines []string
		lines = append(lines, Marker)
		for _, d := range c.DNS {
			lines = append(lines, "nameserver "+d.String())
		}
		for _, d := range c.Domains {
			p := filepath.Join(ResolverDir, d)
			if b, err := os.ReadFile(p); err == nil && !strings.Contains(string(b), Marker) {
				r.DNSDetail = "split DNS not applied: " + p + " exists and is not managed by HCG VPN"
				return r, nil
			}
			if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
				r.DNSDetail = "split DNS not applied: " + err.Error()
				return r, nil
			}
		}
		r.DNSApplied = true
		r.DNSDetail = "split DNS via " + ResolverDir + " for " + strings.Join(c.Domains, ", ")
	}
	return r, nil
}

// Remove undoes Apply: removes routes (they also vanish with the utun) and
// the resolver files HCG VPN wrote.
func Remove(run Runner, c Config) error {
	var errs []error
	for _, p := range c.Routes {
		_, _ = run("route", "-q", "-n", "delete", "-inet", p.Masked().String(), "-interface", c.Interface)
	}
	for _, d := range c.Domains {
		p := filepath.Join(ResolverDir, d)
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), Marker) {
			if err := os.Remove(p); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// RouteInterface returns the interface the system would use for dst.
func RouteInterface(run Runner, dst netip.Addr) (string, error) {
	out, err := run("route", "-n", "get", dst.String())
	if err != nil {
		return "", nil
	}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && k == "interface" {
			return strings.TrimSpace(v), nil
		}
	}
	return "", nil
}

// IPForwarding is not used on macOS (clients only).
func IPForwarding() bool { return false }

// EnableIPForwarding is not supported on macOS (gateways are Linux).
func EnableIPForwarding() error { return errors.New("gateways run on Linux") }

// UDPListening is not used on macOS (gateways are Linux).
func UDPListening(int) bool { return false }
