//go:build linux

package wg

import (
	"net/netip"
	"os"
	"testing"

	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

// Needs root and /dev/net/tun; skipped otherwise.
func TestUserspaceConfigureAndStats(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no TUN device")
	}
	d, err := Userspace{}.Open("hcgtest0", 1420)
	if err != nil {
		t.Skip("cannot create TUN here: ", err)
	}
	defer d.Close()
	k, _ := wgkey.Generate()
	p1, _ := wgkey.Generate()
	p2, _ := wgkey.Generate()
	cfg := DeviceConfig{PrivateKey: k, ListenPort: 45871, Peers: []PeerConfig{
		{PublicKey: p1.Public(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}},
		{PublicKey: p2.Public(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")}},
	}}
	if err := d.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	st, err := d.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Peers) != 2 {
		t.Fatalf("stats = %+v", st)
	}
	// Remove one peer; the other stays.
	cfg.Peers = cfg.Peers[:1]
	if err := d.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	st, _ = d.Stats()
	if len(st.Peers) != 1 || st.Peers[0].PublicKey != p1.Public() {
		t.Fatalf("after removal stats = %+v", st)
	}
}
