package ipam

import (
	"net/netip"
	"testing"
)

func TestAllocate(t *testing.T) {
	p := netip.MustParsePrefix("10.62.0.0/29") // hosts .1-.6, .1 = gateway
	in, ret := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	var got []string
	for i := 0; i < 5; i++ {
		a, err := Allocate(p, in, ret)
		if err != nil {
			t.Fatal(err)
		}
		in[a] = true
		got = append(got, a.String())
	}
	if got[0] != "10.62.0.2" || got[4] != "10.62.0.6" {
		t.Fatal(got)
	}
	if _, err := Allocate(p, in, ret); err != ErrFull {
		t.Fatal("expected full")
	}
	delete(in, netip.MustParseAddr("10.62.0.3"))
	ret[netip.MustParseAddr("10.62.0.3")] = true
	if a, _ := Allocate(p, in, ret); a.String() != "10.62.0.3" {
		t.Fatal("retired address should be reused only when nothing else is free", a)
	}
}
