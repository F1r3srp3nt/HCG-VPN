package model

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testConfig(t *testing.T) Config {
	b, err := os.ReadFile("../../deploy/test/gateway.test.json")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), "@HCG_SERVER_FINGERPRINT@", strings.Repeat("ab", 32), 1)
	var c Config
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		t.Fatal(err)
	}
	return c.WithDefaults()
}

func TestTestConfigValid(t *testing.T) {
	if err := testConfig(t).Validate(); err != nil {
		t.Fatal(err)
	}
}

func expectInvalid(t *testing.T, name string, mut func(*Config), want string) {
	t.Helper()
	c := testConfig(t)
	mut(&c)
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: got %v, want error containing %q", name, err, want)
	}
}

func ws(c *Config, id string) *WorkspaceConfig {
	for i := range c.Workspaces {
		if c.Workspaces[i].ID == id {
			return &c.Workspaces[i]
		}
	}
	panic(id)
}

func TestIsolationRules(t *testing.T) {
	expectInvalid(t, "collaborator gets administrative", func(c *Config) { w := ws(c, "unimatch"); w.Resources = append(w.Resources, "hcg-admin") }, "cannot be granted administrative")
	expectInvalid(t, "collaborator gets internal", func(c *Config) { w := ws(c, "unimatch"); w.Resources = append(w.Resources, "hcg-server") }, "cannot be granted internal")
	expectInvalid(t, "overlapping subnets", func(c *Config) { ws(c, "unimatch").Subnet = "10.60.0.0/16" }, "overlaps")
	expectInvalid(t, "resource into device subnet", func(c *Config) {
		c.Resources = append(c.Resources, Resource{Name: "sneaky", CIDR: "10.60.0.0/24", Protocol: "any", Purpose: "service", Classification: "shared"})
	}, "overlaps the device subnet")
	expectInvalid(t, "public resource", func(c *Config) { c.Resources[0].CIDR = "8.8.8.8/32" }, "not a private address")
	expectInvalid(t, "too broad", func(c *Config) { c.Resources[0].CIDR = "10.0.0.0/7" }, "")
	expectInvalid(t, "tcp without ports", func(c *Config) { c.Resources[0].Ports = nil }, "least privilege")
	expectInvalid(t, "dns record to ungranted host", func(c *Config) {
		w := ws(c, "unimatch")
		w.DNSRecords = append(w.DNSRecords, DNSRecord{Name: "hcg-server", Address: "10.20.0.10"})
	}, "not granted")
	expectInvalid(t, "duplicate port", func(c *Config) { ws(c, "unimatch").ListenPort = 51820 }, "listenPort")
	expectInvalid(t, "device trust without UEM", func(c *Config) { ws(c, "unimatch").RequireDeviceTrust = true }, "no UEM adapter")
}

func TestProductionRequiresApprovalAndCentralIdentity(t *testing.T) {
	expectInvalid(t, "production without approval", func(c *Config) { c.Environment = EnvProduction }, "productionApproval")
	expectInvalid(t, "production with local admin", func(c *Config) {
		c.Environment = EnvProduction
		c.ProductionApproval = &ProductionApproval{ApprovedBy: "owner", ApprovedAt: "2026-12-01"}
	}, "hcg-connect")
	expectInvalid(t, "production without firewall", func(c *Config) {
		c.Environment = EnvProduction
		c.Firewall.Backend = "none"
	}, "nftables")
}

func TestLoadRefusesSecrets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gw.json")
	os.WriteFile(p, []byte(`{"contractVersion":"hcg.vpn.gateway/1","privateKey":"x"}`), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
}
