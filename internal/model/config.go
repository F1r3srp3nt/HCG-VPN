// Package model holds the gateway configuration (non-secret, declarative)
// and its validation rules. Organization isolation is enforced here first:
// a configuration that would let a collaborator workspace reach internal or
// administrative resources, overlap another workspace, or route everything
// through the VPN is refused before anything is applied.
package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
)

// ConfigContract is the version of gateway.json this release reads.
const ConfigContract = "hcg.vpn.gateway/1"

// Environments.
const (
	EnvTest       = "test"
	EnvProduction = "production"
)

// Authority modes.
const (
	AuthorityLocal      = "local-administration" // TEST only: a per-gateway administrator token
	AuthorityHCGConnect = "hcg-connect"          // central HCG Connect identity + ERP App Access
)

// Workspace kinds.
const (
	KindInternal     = "internal"     // HCG staff
	KindCollaborator = "collaborator" // external organizations (e.g. Unimatch)
)

// Resource classifications.
const (
	ClassShared         = "shared"         // may be granted to collaborator workspaces
	ClassInternal       = "internal"       // HCG internal services: internal workspaces only
	ClassAdministrative = "administrative" // administrative systems: internal workspaces only
)

// Config is gateway.json. It never contains a secret.
type Config struct {
	ContractVersion    string              `json:"contractVersion"`
	GatewayID          string              `json:"gatewayId"`
	Environment        string              `json:"environment"`
	ProductionApproval *ProductionApproval `json:"productionApproval,omitempty"`
	PublicEndpoint     string              `json:"publicEndpoint"`   // host clients dial (IP or DNS name)
	ManagementListen   string              `json:"managementListen"` // e.g. 0.0.0.0:7443
	ManagementURL      string              `json:"managementUrl"`    // e.g. https://192.0.2.1:7443
	WireGuard          WireGuardConfig     `json:"wireguard"`
	Firewall           FirewallConfig      `json:"firewall"`
	Authority          AuthorityConfig     `json:"authority"`
	UEM                UEMConfig           `json:"uem"`
	HCGServer          *HCGServerRef       `json:"hcgServer,omitempty"`
	Resources          []Resource          `json:"resources"`
	Workspaces         []WorkspaceConfig   `json:"workspaces"`
}

// ProductionApproval records the owner's explicit approval to run a
// production gateway. Without it, environment "production" is refused.
type ProductionApproval struct {
	ApprovedBy string `json:"approvedBy"`
	ApprovedAt string `json:"approvedAt"`
	Reference  string `json:"reference"`
}

// WireGuardConfig selects the WireGuard implementation.
type WireGuardConfig struct {
	Mode string `json:"mode"` // userspace (wireguard-go, embedded) | kernel (Linux module + wg tool)
	MTU  int    `json:"mtu"`
}

// FirewallConfig selects the firewall backend.
type FirewallConfig struct {
	Backend string `json:"backend"` // nftables | none (none is refused in production)
	// AllowOtherForwarding keeps forwarding that does not involve HCG VPN
	// interfaces. Off (the default) suits a dedicated gateway: the host then
	// forwards only HCG VPN traffic, so nobody on the gateway's own networks
	// can use it as a router into the private service networks.
	AllowOtherForwarding bool `json:"allowOtherForwarding"`
}

// AuthorityConfig selects who may administer and enroll.
type AuthorityConfig struct {
	Mode       string          `json:"mode"`
	HCGConnect json.RawMessage `json:"hcgConnect,omitempty"` // identity.HCGConnectConfig
}

// UEMConfig selects the device-trust adapter.
type UEMConfig struct {
	Mode             string   `json:"mode"` // not-configured | static | hcg-uem (pending HCG UEM API)
	TrustedDeviceIDs []string `json:"trustedDeviceIds,omitempty"`
}

// HCGServerRef pins the HCG Server this gateway connects private services to.
type HCGServerRef struct {
	Name        string `json:"name"`
	Address     string `json:"address"`     // device API host:port, e.g. 10.20.0.10:7610
	Fingerprint string `json:"fingerprint"` // SHA-256 SPKI hex, as hcg-agent prints it
}

// Resource is a private destination that workspaces may be granted.
type Resource struct {
	Name           string `json:"name"`
	CIDR           string `json:"cidr"`
	Protocol       string `json:"protocol"` // tcp | udp | icmp | any
	Ports          []int  `json:"ports,omitempty"`
	Purpose        string `json:"purpose"`        // service | mail | hcg-server
	Classification string `json:"classification"` // shared | internal | administrative
}

// DNSRecord is a private name answered by a workspace's DNS.
type DNSRecord struct {
	Name    string `json:"name"` // relative to the workspace domain, e.g. "hcg-server"
	Address string `json:"address"`
}

// WorkspaceConfig is one isolated private network.
type WorkspaceConfig struct {
	ID                 string      `json:"id"`
	Name               string      `json:"name"`
	Kind               string      `json:"kind"`
	OrgID              string      `json:"orgId,omitempty"` // HCG Connect organisation for permission checks
	Subnet             string      `json:"subnet"`
	ListenPort         int         `json:"listenPort"`
	DNSDomain          string      `json:"dnsDomain"`
	AllowPeerToPeer    bool        `json:"allowPeerToPeer"`
	RequireDeviceTrust bool        `json:"requireDeviceTrust"`
	NAT                string      `json:"nat"` // masquerade | routed
	MaxDevices         int         `json:"maxDevices"`
	Resources          []string    `json:"resources"`
	DNSRecords         []DNSRecord `json:"dnsRecords,omitempty"`
}

// Interface returns the WireGuard interface name of the workspace.
func (w WorkspaceConfig) Interface() string { return "hcgv-" + w.ID }

// Prefix returns the parsed subnet.
func (w WorkspaceConfig) Prefix() netip.Prefix { return netip.MustParsePrefix(w.Subnet).Masked() }

// GatewayAddr is the gateway's address inside the workspace (first host).
func (w WorkspaceConfig) GatewayAddr() netip.Addr { return w.Prefix().Addr().Next() }

var (
	wsIDRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{1,9}$`) // interface names are limited to 15 bytes
	gwIDRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)
	resNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	labelRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	domainRe   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	hex64Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	secretLike = regexp.MustCompile(`(?i)"[^"]*(secret|password|private_?key|privateKey|token|api_?key)[^"]*"\s*:`)
)

// Load reads and validates gateway.json. A file that looks like it holds a
// secret is refused: secrets live in the key directory, never in config.
func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if m := secretLike.Find(b); m != nil {
		return c, fmt.Errorf("%s contains a secret-looking key %s; secrets belong in the protected key directory, not in configuration", path, strings.TrimSpace(string(m)))
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	c = c.WithDefaults()
	return c, c.Validate()
}

// WithDefaults fills safe defaults.
func (c Config) WithDefaults() Config {
	if c.WireGuard.Mode == "" {
		c.WireGuard.Mode = "kernel"
	}
	if c.WireGuard.MTU == 0 {
		c.WireGuard.MTU = 1420
	}
	if c.Firewall.Backend == "" {
		c.Firewall.Backend = "nftables"
	}
	if c.UEM.Mode == "" {
		c.UEM.Mode = "not-configured"
	}
	for i := range c.Workspaces {
		w := &c.Workspaces[i]
		if w.NAT == "" {
			w.NAT = "masquerade"
		}
		if w.MaxDevices == 0 {
			w.MaxDevices = 200
		}
	}
	for i := range c.Resources {
		if c.Resources[i].Protocol == "" {
			c.Resources[i].Protocol = "tcp"
		}
		if c.Resources[i].Purpose == "" {
			c.Resources[i].Purpose = "service"
		}
	}
	return c
}

// Validate checks every rule. It returns all problems at once.
func (c Config) Validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }

	if c.ContractVersion != ConfigContract {
		add("contractVersion must be %q", ConfigContract)
	}
	if !gwIDRe.MatchString(c.GatewayID) {
		add("gatewayId %q is not valid", c.GatewayID)
	}
	switch c.Environment {
	case EnvTest:
	case EnvProduction:
		if c.ProductionApproval == nil || c.ProductionApproval.ApprovedBy == "" || c.ProductionApproval.ApprovedAt == "" {
			add("environment \"production\" requires productionApproval (approvedBy, approvedAt) recorded from the owner's explicit approval")
		}
		if c.Authority.Mode != AuthorityHCGConnect {
			add("production gateways must use the hcg-connect authority; local administration is for the TEST environment only")
		}
		if c.Firewall.Backend != "nftables" {
			add("production gateways must enforce isolation with the nftables firewall")
		}
	default:
		add("environment must be \"test\" or \"production\"")
	}
	if c.PublicEndpoint == "" {
		add("publicEndpoint is required")
	}
	if _, err := netip.ParseAddrPort(c.ManagementListen); err != nil {
		add("managementListen %q must be address:port", c.ManagementListen)
	}
	if !strings.HasPrefix(c.ManagementURL, "https://") {
		add("managementUrl must be https")
	}
	if c.WireGuard.Mode != "userspace" && c.WireGuard.Mode != "kernel" {
		add("wireguard.mode must be userspace or kernel")
	}
	if c.WireGuard.MTU < 1280 || c.WireGuard.MTU > 1500 {
		add("wireguard.mtu must be 1280..1500")
	}
	if c.Firewall.Backend != "nftables" && c.Firewall.Backend != "none" {
		add("firewall.backend must be nftables or none")
	}
	if c.Authority.Mode != AuthorityLocal && c.Authority.Mode != AuthorityHCGConnect {
		add("authority.mode must be %q or %q", AuthorityLocal, AuthorityHCGConnect)
	}
	switch c.UEM.Mode {
	case "not-configured", "static", "hcg-uem":
	default:
		add("uem.mode must be not-configured, static or hcg-uem")
	}
	if c.HCGServer != nil {
		if _, err := netip.ParseAddrPort(c.HCGServer.Address); err != nil {
			add("hcgServer.address %q must be ip:port", c.HCGServer.Address)
		}
		if !hex64Re.MatchString(strings.ToLower(strings.ReplaceAll(c.HCGServer.Fingerprint, " ", ""))) {
			add("hcgServer.fingerprint must be the 64-hex SHA-256 SPKI fingerprint printed by hcg-agent")
		}
	}

	res := map[string]Resource{}
	for _, r := range c.Resources {
		if !resNameRe.MatchString(r.Name) {
			add("resource name %q is not valid", r.Name)
			continue
		}
		if _, dup := res[r.Name]; dup {
			add("resource %q is defined twice", r.Name)
		}
		res[r.Name] = r
		p, err := netip.ParsePrefix(r.CIDR)
		if err != nil || !p.Addr().Is4() {
			add("resource %s: cidr %q must be an IPv4 prefix", r.Name, r.CIDR)
			continue
		}
		if p.Bits() < 8 {
			add("resource %s: %s is too broad; grant specific private networks", r.Name, r.CIDR)
		}
		if !p.Addr().IsPrivate() {
			add("resource %s: %s is not a private address range; HCG VPN connects private services only", r.Name, r.CIDR)
		}
		if !slices.Contains([]string{"tcp", "udp", "icmp", "any"}, r.Protocol) {
			add("resource %s: protocol must be tcp, udp, icmp or any", r.Name)
		}
		if (r.Protocol == "tcp" || r.Protocol == "udp") && len(r.Ports) == 0 {
			add("resource %s: list the %s ports that are allowed (least privilege)", r.Name, r.Protocol)
		}
		if (r.Protocol == "icmp" || r.Protocol == "any") && len(r.Ports) > 0 {
			add("resource %s: ports only apply to tcp or udp", r.Name)
		}
		for _, port := range r.Ports {
			if port < 1 || port > 65535 {
				add("resource %s: port %d is out of range", r.Name, port)
			}
		}
		if !slices.Contains([]string{"service", "mail", "hcg-server"}, r.Purpose) {
			add("resource %s: purpose must be service, mail or hcg-server", r.Name)
		}
		if !slices.Contains([]string{ClassShared, ClassInternal, ClassAdministrative}, r.Classification) {
			add("resource %s: classification must be shared, internal or administrative", r.Name)
		}
	}

	ids := map[string]bool{}
	ports := map[int]string{}
	domains := map[string]string{}
	var subnets []struct {
		id string
		p  netip.Prefix
	}
	for _, w := range c.Workspaces {
		if !wsIDRe.MatchString(w.ID) {
			add("workspace id %q must match %s", w.ID, wsIDRe)
			continue
		}
		if ids[w.ID] {
			add("workspace %q is defined twice", w.ID)
		}
		ids[w.ID] = true
		if w.Name == "" {
			add("workspace %s needs a name", w.ID)
		}
		if w.Kind != KindInternal && w.Kind != KindCollaborator {
			add("workspace %s: kind must be internal or collaborator", w.ID)
		}
		p, err := netip.ParsePrefix(w.Subnet)
		if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 16 || p.Bits() > 28 {
			add("workspace %s: subnet %q must be a private IPv4 /16../28", w.ID, w.Subnet)
			continue
		}
		if p != p.Masked() {
			add("workspace %s: subnet %s has host bits set", w.ID, w.Subnet)
		}
		for _, o := range subnets {
			if o.p.Overlaps(p) {
				add("workspace %s: subnet %s overlaps workspace %s", w.ID, p, o.id)
			}
		}
		subnets = append(subnets, struct {
			id string
			p  netip.Prefix
		}{w.ID, p.Masked()})
		if w.ListenPort < 1024 || w.ListenPort > 65535 {
			add("workspace %s: listenPort must be 1024..65535", w.ID)
		} else if o, dup := ports[w.ListenPort]; dup {
			add("workspace %s: listenPort %d is used by %s", w.ID, w.ListenPort, o)
		}
		ports[w.ListenPort] = w.ID
		if !domainRe.MatchString(w.DNSDomain) {
			add("workspace %s: dnsDomain %q is not valid", w.ID, w.DNSDomain)
		} else if o, dup := domains[w.DNSDomain]; dup {
			add("workspace %s: dnsDomain is used by %s", w.ID, o)
		}
		domains[w.DNSDomain] = w.ID
		if w.NAT != "masquerade" && w.NAT != "routed" {
			add("workspace %s: nat must be masquerade or routed", w.ID)
		}
		if w.MaxDevices < 1 {
			add("workspace %s: maxDevices must be positive", w.ID)
		}
		if w.RequireDeviceTrust && c.UEM.Mode == "not-configured" {
			add("workspace %s requires device trust but no UEM adapter is configured; enrollment would always be refused", w.ID)
		}
		seen := map[string]bool{}
		for _, rn := range w.Resources {
			r, ok := res[rn]
			if !ok {
				add("workspace %s: unknown resource %q", w.ID, rn)
				continue
			}
			if seen[rn] {
				add("workspace %s: resource %q listed twice", w.ID, rn)
			}
			seen[rn] = true
			if w.Kind == KindCollaborator && r.Classification != ClassShared {
				add("workspace %s is a collaborator workspace and cannot be granted %s resource %q", w.ID, r.Classification, rn)
			}
		}
		for _, rec := range w.DNSRecords {
			if !labelRe.MatchString(rec.Name) {
				add("workspace %s: DNS record name %q must be one label", w.ID, rec.Name)
			}
			a, err := netip.ParseAddr(rec.Address)
			if err != nil || !a.Is4() {
				add("workspace %s: DNS record %s needs an IPv4 address", w.ID, rec.Name)
				continue
			}
			if !c.reachable(w, a, res) && a != w.GatewayAddrSafe() {
				add("workspace %s: DNS record %s points to %s, which the workspace is not granted", w.ID, rec.Name, a)
			}
		}
	}
	// No resource may point into any workspace's device subnet: devices are
	// never resources, so no grant can cross workspaces.
	for _, r := range c.Resources {
		rp, err := netip.ParsePrefix(r.CIDR)
		if err != nil {
			continue
		}
		for _, s := range subnets {
			if s.p.Overlaps(rp) {
				add("resource %s (%s) overlaps the device subnet of workspace %s", r.Name, r.CIDR, s.id)
			}
		}
	}
	if len(c.Workspaces) == 0 {
		add("at least one workspace is required")
	}
	return errors.Join(errs...)
}

// GatewayAddrSafe is GatewayAddr without panicking on an invalid subnet.
func (w WorkspaceConfig) GatewayAddrSafe() netip.Addr {
	p, err := netip.ParsePrefix(w.Subnet)
	if err != nil {
		return netip.Addr{}
	}
	return p.Masked().Addr().Next()
}

func (c Config) reachable(w WorkspaceConfig, a netip.Addr, res map[string]Resource) bool {
	for _, rn := range w.Resources {
		if r, ok := res[rn]; ok {
			if p, err := netip.ParsePrefix(r.CIDR); err == nil && p.Contains(a) {
				return true
			}
		}
	}
	return false
}

// Workspace returns a workspace by ID.
func (c Config) Workspace(id string) (WorkspaceConfig, bool) {
	for _, w := range c.Workspaces {
		if w.ID == id {
			return w, true
		}
	}
	return WorkspaceConfig{}, false
}

// ResourcesOf resolves a workspace's granted resources.
func (c Config) ResourcesOf(w WorkspaceConfig) []Resource {
	var out []Resource
	for _, rn := range w.Resources {
		for _, r := range c.Resources {
			if r.Name == rn {
				out = append(out, r)
			}
		}
	}
	return out
}

// PublicWorkspace renders the API view.
func (c Config) PublicWorkspace(w WorkspaceConfig, active, revoked int) contracts.Workspace {
	var rs []contracts.Resource
	for _, r := range c.ResourcesOf(w) {
		rs = append(rs, contracts.Resource{Name: r.Name, CIDR: r.CIDR, Protocol: r.Protocol, Ports: r.Ports, Purpose: r.Purpose})
	}
	return contracts.Workspace{ID: w.ID, Name: w.Name, Subnet: w.Prefix().String(), GatewayAddress: w.GatewayAddr().String(),
		ListenPort: w.ListenPort, DNSDomain: w.DNSDomain, AllowPeerToPeer: w.AllowPeerToPeer, RequireDeviceTrust: w.RequireDeviceTrust,
		Resources: rs, ActiveDevices: active, RevokedDevices: revoked}
}
