package hcgmail

import (
	"net/netip"
	"testing"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
)

func TestEvaluate(t *testing.T) {
	a := netip.MustParseAddr("10.40.0.10")
	if v := Evaluate(nil, "mail", a); v.VPNInstalled || v.ViaVPN || !v.TLSUnaffected {
		t.Fatal(v)
	}
	st := &contracts.Status{State: contracts.StateConnected, Routes: []string{"10.40.0.10/32", "10.20.0.0/24"}, MailRoute: contracts.MailRouteStatus{AllowedIPs: []string{"10.40.0.10/32"}}}
	if v := Evaluate(st, "mail", a); !v.ViaMailRoute {
		t.Fatal(v)
	}
	if v := Evaluate(st, "x", netip.MustParseAddr("10.20.0.5")); v.ViaMailRoute || !v.ViaVPN {
		t.Fatal(v)
	}
	if v := Evaluate(st, "gmail", netip.MustParseAddr("142.250.0.1")); v.ViaVPN {
		t.Fatal(v)
	}
	st.State = contracts.StateDisconnected
	if v := Evaluate(st, "mail", a); v.ViaMailRoute {
		t.Fatal(v)
	}
}
