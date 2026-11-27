package wg

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// Kernel drives the Linux kernel WireGuard module with `ip` and `wg`.
type Kernel struct{}

// Name implements Backend.
func (Kernel) Name() string { return "kernel" }

type kernelDevice struct{ name string }

func run(stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Open creates (or adopts) a kernel WireGuard interface.
func (Kernel) Open(name string, mtu int) (Device, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("the kernel WireGuard backend is Linux only")
	}
	if _, err := run("", "ip", "link", "show", "dev", name); err != nil {
		if _, err := run("", "ip", "link", "add", "dev", name, "type", "wireguard"); err != nil {
			return nil, fmt.Errorf("%w (is the wireguard kernel module available? use wireguard.mode \"userspace\" otherwise)", err)
		}
	}
	if _, err := run("", "ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu)); err != nil {
		return nil, err
	}
	return &kernelDevice{name: name}, nil
}

func (d *kernelDevice) Name() string { return d.name }

func (d *kernelDevice) Stats() (DeviceStats, error) {
	out, err := run("", "wg", "show", d.name, "dump")
	if err != nil {
		return DeviceStats{}, err
	}
	return ParseDump(out)
}

func (d *kernelDevice) Configure(cfg DeviceConfig) error {
	if cfg.PrivateKey.IsZero() {
		return errors.New("no private key")
	}
	cur, err := d.Stats()
	if err != nil {
		return err
	}
	// The private key is passed on stdin, never on the command line.
	args := []string{"set", d.name, "private-key", "/dev/stdin"}
	if cfg.ListenPort != 0 {
		args = append(args, "listen-port", fmt.Sprint(cfg.ListenPort))
	}
	want := map[string]bool{}
	for _, p := range cfg.Peers {
		want[p.PublicKey.String()] = true
	}
	for _, p := range cur.Peers {
		if !want[p.PublicKey.String()] {
			args = append(args, "peer", p.PublicKey.String(), "remove")
		}
	}
	for _, p := range cfg.Peers {
		ips := make([]string, len(p.AllowedIPs))
		for i, a := range p.AllowedIPs {
			ips[i] = a.String()
		}
		args = append(args, "peer", p.PublicKey.String(), "allowed-ips", strings.Join(ips, ","),
			"persistent-keepalive", fmt.Sprint(p.PersistentKeepalive))
		if p.Endpoint != "" {
			args = append(args, "endpoint", p.Endpoint)
		}
	}
	_, err = run(cfg.PrivateKey.Base64()+"\n", "wg", args...)
	return err
}

func (d *kernelDevice) Close() error {
	_, err := run("", "ip", "link", "del", "dev", d.name)
	return err
}
