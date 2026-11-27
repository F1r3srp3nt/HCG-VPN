package wg

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

func TestBuildAndParseUAPI(t *testing.T) {
	k, _ := wgkey.Generate()
	keep, _ := wgkey.Generate()
	stale, _ := wgkey.Generate()
	cur := DeviceStats{ListenPort: 51820, Peers: []PeerStats{{PublicKey: keep.Public()}, {PublicKey: stale.Public()}}}
	out := BuildUAPI(cur, DeviceConfig{PrivateKey: k, ListenPort: 51820, Peers: []PeerConfig{{PublicKey: keep.Public(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.62.0.2/32")}}}})
	if strings.Contains(out, "listen_port") {
		t.Fatal("unchanged port must not be re-sent (rebinding)")
	}
	if !strings.Contains(out, "public_key="+stale.Public().Hex()+"\nremove=true") {
		t.Fatal("stale peer not removed:\n" + out)
	}
	if strings.Contains(out, "replace_peers") {
		t.Fatal("must not drop all sessions")
	}
	get := "private_key=" + k.Hex() + "\nlisten_port=51822\npublic_key=" + keep.Public().Hex() +
		"\nendpoint=172.31.2.2:40000\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\nrx_bytes=10\ntx_bytes=20\nallowed_ip=10.62.0.2/32\nerrno=0\n"
	st, err := ParseUAPI(get)
	if err != nil {
		t.Fatal(err)
	}
	if st.ListenPort != 51822 || len(st.Peers) != 1 || st.Peers[0].RxBytes != 10 || !st.Peers[0].LastHandshake.Equal(time.Unix(1700000000, 5)) {
		t.Fatalf("%+v", st)
	}
}
