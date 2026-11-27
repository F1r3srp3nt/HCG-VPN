package dnsserver

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestZone(t *testing.T) {
	z := NewZone("int.hcg-vpn.internal", netip.MustParseAddr("10.60.0.1"), map[string]netip.Addr{"hcg-server": netip.MustParseAddr("10.20.0.10")})
	s, err := Listen("127.0.0.1:0", z)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	q := func(name string) (netip.Addr, dnsmessage.RCode) {
		c, err := net.Dial("udp", s.conn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		a, rc, err := Query(c, name)
		if err != nil {
			t.Fatal(err)
		}
		return a, rc
	}
	if a, _ := q("HCG-Server.int.hcg-vpn.internal"); a.String() != "10.20.0.10" {
		t.Fatal(a)
	}
	if a, _ := q("gateway.int.hcg-vpn.internal"); a.String() != "10.60.0.1" {
		t.Fatal(a)
	}
	if _, rc := q("nope.int.hcg-vpn.internal"); rc != dnsmessage.RCodeNameError {
		t.Fatal(rc)
	}
	if _, rc := q("example.com"); rc != dnsmessage.RCodeRefused {
		t.Fatal("must not recurse:", rc)
	}
	if _, rc := q("hcg-server.unimatch.hcg-vpn.internal"); rc != dnsmessage.RCodeRefused {
		t.Fatal("other workspace domain must be refused:", rc)
	}
}
