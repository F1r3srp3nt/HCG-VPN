package firewall

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
)

func cfg(t *testing.T) model.Config {
	b, _ := os.ReadFile("../../deploy/test/gateway.test.json")
	var c model.Config
	if err := json.Unmarshal([]byte(strings.Replace(string(b), "@HCG_SERVER_FINGERPRINT@", strings.Repeat("ab", 32), 1)), &c); err != nil {
		t.Fatal(err)
	}
	return c.WithDefaults()
}

func chain(rules, name string) string {
	i := strings.Index(rules, "chain "+name+" {")
	if i < 0 {
		return ""
	}
	j := strings.Index(rules[i:], "\n\t}")
	return rules[i : i+j]
}

func TestRender(t *testing.T) {
	r := Render(Input{Config: cfg(t), Devices: map[string][]netip.Addr{"unimatch": {netip.MustParseAddr("10.62.0.3"), netip.MustParseAddr("10.62.0.2")}}})
	uni := chain(r, "from_unimatch")
	if !strings.Contains(uni, "ip daddr 10.30.0.10/32 tcp dport 80 accept") {
		t.Fatal("collaborator grant missing:\n" + uni)
	}
	for _, forbidden := range []string{"10.20.0.", "10.40.0.", "10.60.0.", "10.61.0."} {
		if strings.Contains(uni, forbidden) {
			t.Fatalf("collaborator chain mentions %s:\n%s", forbidden, uni)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(uni), "counter drop") {
		t.Fatal("chain must end in drop")
	}
	if !strings.Contains(r, "elements = { 10.62.0.2, 10.62.0.3 }") {
		t.Fatal("device set missing or unsorted")
	}
	if !strings.Contains(chain(r, "to_unimatch"), "ct state established,related accept") || strings.Contains(chain(r, "to_unimatch"), "@dev_unimatch accept") {
		t.Fatal("collaborator workspace must not allow peer-to-peer")
	}
	if !strings.Contains(chain(r, "from_hcg_dev"), `oifname "hcgv-hcg-dev" ip daddr @dev_hcg_dev accept`) {
		t.Fatal("peer-to-peer workspace rule missing")
	}
	if !strings.Contains(chain(r, "forward"), "# dedicated gateway") {
		t.Fatal("exclusive forwarding missing")
	}
	if Hash(r) != Hash(Render(Input{Config: cfg(t), Devices: map[string][]netip.Addr{"unimatch": {netip.MustParseAddr("10.62.0.2"), netip.MustParseAddr("10.62.0.3")}}})) {
		t.Fatal("render not deterministic")
	}
}
