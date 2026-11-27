// Package wg drives WireGuard interfaces. Two interchangeable backends
// implement Backend:
//
//   - Userspace embeds the reference userspace implementation, wireguard-go
//     (golang.zx2c4.com/wireguard), and creates a TUN (Linux) or utun (macOS)
//     device. It needs no kernel module.
//   - Kernel uses the Linux kernel module through `ip link` and the reference
//     `wg` tool.
//
// HCG VPN never implements WireGuard's cryptography itself.
package wg

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

// PeerConfig is one desired peer.
type PeerConfig struct {
	PublicKey           wgkey.PublicKey
	AllowedIPs          []netip.Prefix
	Endpoint            string // ip:port; empty on the gateway (peers roam)
	PersistentKeepalive int
}

// DeviceConfig is the complete desired configuration of an interface.
type DeviceConfig struct {
	PrivateKey wgkey.PrivateKey
	ListenPort int // 0 = random (clients)
	Peers      []PeerConfig
}

// PeerStats is the observed state of a peer.
type PeerStats struct {
	PublicKey     wgkey.PublicKey
	Endpoint      string
	AllowedIPs    []netip.Prefix
	LastHandshake time.Time // zero = never
	RxBytes       uint64
	TxBytes       uint64
}

// DeviceStats is the observed state of an interface.
type DeviceStats struct {
	ListenPort int
	Peers      []PeerStats
}

// Device is one WireGuard interface.
type Device interface {
	Name() string
	// Configure converges the interface to cfg without disturbing peers
	// that stay: stale peers are removed, others are added or updated.
	Configure(cfg DeviceConfig) error
	Stats() (DeviceStats, error)
	Close() error
}

// Backend creates interfaces.
type Backend interface {
	Name() string
	Open(name string, mtu int) (Device, error)
}

// BuildUAPI renders a WireGuard cross-platform configuration (UAPI "set")
// operation that converges current to desired.
func BuildUAPI(current DeviceStats, desired DeviceConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", desired.PrivateKey.Hex())
	if desired.ListenPort != 0 && desired.ListenPort != current.ListenPort {
		fmt.Fprintf(&b, "listen_port=%d\n", desired.ListenPort)
	}
	want := map[wgkey.PublicKey]bool{}
	for _, p := range desired.Peers {
		want[p.PublicKey] = true
	}
	for _, p := range current.Peers {
		if !want[p.PublicKey] {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", p.PublicKey.Hex())
		}
	}
	peers := append([]PeerConfig(nil), desired.Peers...)
	sort.Slice(peers, func(i, j int) bool { return peers[i].PublicKey.String() < peers[j].PublicKey.String() })
	for _, p := range peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String()
}

// ParseUAPI parses the answer of a UAPI "get" operation.
func ParseUAPI(s string) (DeviceStats, error) {
	var st DeviceStats
	var cur *PeerStats
	var hsSec, hsNsec int64
	flush := func() {
		if cur != nil {
			if hsSec != 0 || hsNsec != 0 {
				cur.LastHandshake = time.Unix(hsSec, hsNsec)
			}
			st.Peers = append(st.Peers, *cur)
		}
		cur, hsSec, hsNsec = nil, 0, 0
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "listen_port":
			st.ListenPort, _ = strconv.Atoi(v)
		case "public_key":
			flush()
			raw, err := hex.DecodeString(v)
			if err != nil || len(raw) != wgkey.KeyLen {
				return st, fmt.Errorf("bad public key in UAPI output")
			}
			cur = &PeerStats{}
			copy(cur.PublicKey[:], raw)
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "allowed_ip":
			if cur != nil {
				if p, err := netip.ParsePrefix(v); err == nil {
					cur.AllowedIPs = append(cur.AllowedIPs, p)
				}
			}
		case "last_handshake_time_sec":
			hsSec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			hsNsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "errno":
			if v != "0" {
				return st, fmt.Errorf("UAPI error %s", v)
			}
		}
	}
	flush()
	return st, sc.Err()
}

// ParseDump parses `wg show <if> dump` (kernel backend).
func ParseDump(s string) (DeviceStats, error) {
	var st DeviceStats
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i, line := range lines {
		f := strings.Split(line, "\t")
		if i == 0 {
			if len(f) >= 3 {
				st.ListenPort, _ = strconv.Atoi(f[2])
			}
			continue
		}
		if len(f) < 8 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(f[0])
		if err != nil || len(raw) != wgkey.KeyLen {
			continue
		}
		var p PeerStats
		copy(p.PublicKey[:], raw)
		if f[2] != "(none)" {
			p.Endpoint = f[2]
		}
		for _, a := range strings.Split(f[3], ",") {
			if pf, err := netip.ParsePrefix(a); err == nil {
				p.AllowedIPs = append(p.AllowedIPs, pf)
			}
		}
		if hs, _ := strconv.ParseInt(f[4], 10, 64); hs > 0 {
			p.LastHandshake = time.Unix(hs, 0)
		}
		p.RxBytes, _ = strconv.ParseUint(f[5], 10, 64)
		p.TxBytes, _ = strconv.ParseUint(f[6], 10, 64)
		st.Peers = append(st.Peers, p)
	}
	return st, nil
}

// ByName returns a backend.
func ByName(name string) (Backend, error) {
	switch name {
	case "userspace":
		return Userspace{}, nil
	case "kernel":
		return Kernel{}, nil
	}
	return nil, fmt.Errorf("unknown WireGuard backend %q", name)
}
