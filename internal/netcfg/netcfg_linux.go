package netcfg

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

// Apply configures a Linux tunnel interface.
func Apply(run Runner, c Config) (Result, error) {
	var r Result
	for _, a := range c.Addresses {
		if _, err := run("ip", "address", "replace", a.String(), "dev", c.Interface); err != nil {
			return r, err
		}
	}
	if _, err := run("ip", "link", "set", "dev", c.Interface, "mtu", fmt.Sprint(c.MTU), "up"); err != nil {
		return r, err
	}
	for _, p := range c.Routes {
		if _, err := run("ip", "route", "replace", p.Masked().String(), "dev", c.Interface); err != nil {
			return r, err
		}
	}
	if len(c.DNS) > 0 && len(c.Domains) > 0 {
		if _, err := exec.LookPath("resolvectl"); err != nil {
			r.DNSDetail = "split DNS not applied: systemd-resolved (resolvectl) is not available; private names resolve only when queried at " + addrs(c.DNS)
			return r, nil
		}
		args := append([]string{"dns", c.Interface}, strings.Fields(addrs(c.DNS))...)
		if _, err := run("resolvectl", args...); err != nil {
			r.DNSDetail = "split DNS not applied: " + err.Error()
			return r, nil
		}
		doms := []string{"domain", c.Interface}
		for _, d := range c.Domains {
			doms = append(doms, "~"+d)
		}
		if _, err := run("resolvectl", doms...); err != nil {
			r.DNSDetail = "split DNS not applied: " + err.Error()
			return r, nil
		}
		r.DNSApplied = true
		r.DNSDetail = "split DNS via systemd-resolved for " + strings.Join(c.Domains, ", ")
	}
	return r, nil
}

// Remove undoes Apply. Routes and addresses disappear with the interface;
// systemd-resolved forgets per-link settings when the link goes away.
func Remove(run Runner, c Config) error {
	if _, err := exec.LookPath("resolvectl"); err == nil && len(c.Domains) > 0 {
		_, _ = run("resolvectl", "revert", c.Interface)
	}
	return nil
}

// RouteInterface returns the interface the system would use for dst.
func RouteInterface(run Runner, dst netip.Addr) (string, error) {
	out, err := run("ip", "route", "get", dst.String())
	if err != nil {
		if strings.Contains(out, "unreachable") {
			return "", nil
		}
		return "", err
	}
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1], nil
		}
	}
	return "", nil
}

// IPForwarding reports whether IPv4 forwarding is on.
func IPForwarding() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// EnableIPForwarding turns IPv4 forwarding on (gateway only).
func EnableIPForwarding() error {
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644)
}

func addrs(a []netip.Addr) string {
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = x.String()
	}
	return strings.Join(s, " ")
}

// UDPListening reports whether a UDP socket is bound to port (any address),
// from the kernel's socket tables.
func UDPListening(port int) bool {
	want := fmt.Sprintf(":%04X", port)
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) > 1 && strings.HasSuffix(fields[1], want) {
				return true
			}
		}
	}
	return false
}
