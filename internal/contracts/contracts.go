// Package contracts holds the wire formats of HCG VPN (docs/CONTRACTS.md).
// Everything that crosses a process or machine boundary is defined here.
package contracts

import "time"

// Format identifiers.
const (
	FormatProfile       = "hcg.vpn.profile/1"
	FormatSignedProfile = "hcg.vpn.signed-profile/1"
	FormatStatus        = "hcg.vpn.status/1"
	FormatDiagnostics   = "hcg.vpn.diagnostics/1"
	FormatGatewayHealth = "hcg.vpn.gateway-health/1"
	InvitationPrefix    = "hcgvpn1:"
)

// Platforms accepted at enrollment.
var Platforms = []string{"macos", "linux", "windows", "ios", "ipados"}

// Device statuses.
const (
	DeviceActive  = "active"
	DeviceRevoked = "revoked"
)

// Connection states reported in Status.
const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateDegraded     = "degraded"
	StateError        = "error"
)

// HandshakeFreshness is how recent a handshake must be for "connected".
const HandshakeFreshness = 180 * time.Second

// Error is the body of every management API error.
type Error struct {
	Error    string `json:"error"`
	Code     string `json:"code"`
	Protocol string `json:"protocol"`
}

// Invitation is the decoded content of an hcgvpn1: string.
type Invitation struct {
	V      int       `json:"v"`
	API    string    `json:"api"`
	Code   string    `json:"code"`
	FP     string    `json:"fp"`
	WS     string    `json:"ws"`
	WSName string    `json:"wsName"`
	Exp    time.Time `json:"exp"`
}

// UEMEvidence is optional device-trust evidence from HCG UEM.
type UEMEvidence struct {
	DeviceID    string `json:"deviceId"`
	Attestation string `json:"attestation"`
}

// EnrollRequest is the body of POST /v1/enroll.
type EnrollRequest struct {
	Code          string       `json:"code"`
	PublicKey     string       `json:"publicKey"`
	DeviceName    string       `json:"deviceName"`
	Platform      string       `json:"platform"`
	ClientVersion string       `json:"clientVersion"`
	UEM           *UEMEvidence `json:"uem,omitempty"`
}

// EnrollResponse is the 201 answer to an enrollment.
type EnrollResponse struct {
	Device     Device        `json:"device"`
	SigningKey string        `json:"signingKey"`
	Profile    SignedProfile `json:"profile"`
}

// Device is an enrolled device (public view).
type Device struct {
	ID              string     `json:"id"`
	Workspace       string     `json:"workspace"`
	Subject         string     `json:"subject"`
	Name            string     `json:"name"`
	Platform        string     `json:"platform"`
	PublicKey       string     `json:"publicKey"`
	Address         string     `json:"address"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"createdAt"`
	RevokedAt       *time.Time `json:"revokedAt"`
	RevokedReason   string     `json:"revokedReason"`
	LastHandshakeAt *time.Time `json:"lastHandshakeAt"`
}

// Ref names a workspace.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ProfileDevice identifies the device a profile was issued to.
type ProfileDevice struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
}

// ProfileInterface is the client's tunnel interface configuration.
type ProfileInterface struct {
	Addresses []string `json:"addresses"`
	MTU       int      `json:"mtu"`
}

// DNS is split-DNS configuration.
type DNS struct {
	Servers      []string `json:"servers"`
	MatchDomains []string `json:"matchDomains"`
}

// ProfileGateway is the gateway peer.
type ProfileGateway struct {
	ID                  string `json:"id"`
	PublicKey           string `json:"publicKey"`
	Endpoint            string `json:"endpoint"`
	PersistentKeepalive int    `json:"persistentKeepalive"`
}

// Routes is what the client sends through the tunnel.
type Routes struct {
	Mode       string   `json:"mode"`
	AllowedIPs []string `json:"allowedIPs"`
}

// MailRoute lists destinations approved for HCG Mail through the tunnel.
type MailRoute struct {
	AllowedIPs []string `json:"allowedIPs"`
}

// Management locates the management API.
type Management struct {
	API            string `json:"api"`
	TLSFingerprint string `json:"tlsFingerprint"`
}

// Profile is everything a client needs except its private key.
type Profile struct {
	Format     string           `json:"format"`
	Product    string           `json:"product"`
	ProfileID  string           `json:"profileId"`
	IssuedAt   time.Time        `json:"issuedAt"`
	Workspace  Ref              `json:"workspace"`
	Device     ProfileDevice    `json:"device"`
	Interface  ProfileInterface `json:"interface"`
	DNS        DNS              `json:"dns"`
	Gateway    ProfileGateway   `json:"gateway"`
	Routes     Routes           `json:"routes"`
	MailRoute  MailRoute        `json:"mailRoute"`
	Management Management       `json:"management"`
}

// SignedProfile is a profile signed by the management Ed25519 key.
type SignedProfile struct {
	Format    string `json:"format"`
	KeyID     string `json:"keyId"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// StatusGateway is the gateway as seen from the client.
type StatusGateway struct {
	Endpoint  string `json:"endpoint"`
	PublicKey string `json:"publicKey"`
}

// MailRouteStatus tells HCG Mail whether an approved mail route is active.
type MailRouteStatus struct {
	Active     bool     `json:"active"`
	AllowedIPs []string `json:"allowedIPs"`
}

// Status is the client's connection status.
type Status struct {
	Format          string          `json:"format"`
	Product         string          `json:"product"`
	Version         string          `json:"version"`
	State           string          `json:"state"`
	Detail          string          `json:"detail"`
	Workspace       *Ref            `json:"workspace"`
	DeviceID        string          `json:"deviceId"`
	Interface       string          `json:"interface"`
	Addresses       []string        `json:"addresses"`
	Gateway         *StatusGateway  `json:"gateway"`
	LastHandshakeAt *time.Time      `json:"lastHandshakeAt"`
	RxBytes         uint64          `json:"rxBytes"`
	TxBytes         uint64          `json:"txBytes"`
	Routes          []string        `json:"routes"`
	DNS             DNS             `json:"dns"`
	MailRoute       MailRouteStatus `json:"mailRoute"`
	UpdatedAt       time.Time       `json:"updatedAt"`
}

// Check results.
const (
	ResultPass = "pass"
	ResultWarn = "warn"
	ResultFail = "fail"
	ResultSkip = "skip"
)

// Check is one diagnostics result.
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

// DiagnosticsReport is a set of checks.
type DiagnosticsReport struct {
	Format      string    `json:"format"`
	GeneratedAt time.Time `json:"generatedAt"`
	Checks      []Check   `json:"checks"`
}

// HelperRequest is one line sent to the local helper socket.
type HelperRequest struct {
	Op            string         `json:"op"`
	SignedProfile *SignedProfile `json:"signedProfile,omitempty"`
	SigningKey    string         `json:"signingKey,omitempty"`
	PrivateKey    string         `json:"privateKey,omitempty"`
}

// HelperResponse is one line answered by the helper.
type HelperResponse struct {
	OK     bool               `json:"ok"`
	Error  string             `json:"error,omitempty"`
	Code   string             `json:"code,omitempty"`
	Status *Status            `json:"status,omitempty"`
	Report *DiagnosticsReport `json:"report,omitempty"`
}

// Resource is a private destination a workspace may reach.
type Resource struct {
	Name     string `json:"name"`
	CIDR     string `json:"cidr"`
	Protocol string `json:"protocol"` // tcp | udp | icmp | any
	Ports    []int  `json:"ports,omitempty"`
	Purpose  string `json:"purpose"` // service | mail | hcg-server
}

// Workspace is the public view of an isolated private network.
type Workspace struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	Subnet             string     `json:"subnet"`
	GatewayAddress     string     `json:"gatewayAddress"`
	ListenPort         int        `json:"listenPort"`
	DNSDomain          string     `json:"dnsDomain"`
	AllowPeerToPeer    bool       `json:"allowPeerToPeer"`
	RequireDeviceTrust bool       `json:"requireDeviceTrust"`
	Resources          []Resource `json:"resources"`
	ActiveDevices      int        `json:"activeDevices"`
	RevokedDevices     int        `json:"revokedDevices"`
}

// InvitationCreateRequest creates an invitation.
type InvitationCreateRequest struct {
	Subject    string `json:"subject"`
	TTLMinutes int    `json:"ttlMinutes"`
}

// InvitationCreateResponse returns the invitation once.
type InvitationCreateResponse struct {
	ID         string    `json:"id"`
	Invitation string    `json:"invitation"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// FirewallHealth is the state of the gateway firewall.
type FirewallHealth struct {
	Backend       string `json:"backend"`
	Loaded        bool   `json:"loaded"`
	RulesetSHA256 string `json:"rulesetSha256"`
}

// InterfaceHealth is one workspace interface on the gateway.
type InterfaceHealth struct {
	Workspace                string `json:"workspace"`
	Name                     string `json:"name"`
	Up                       bool   `json:"up"`
	ListenPort               int    `json:"listenPort"`
	Peers                    int    `json:"peers"`
	PeersWithRecentHandshake int    `json:"peersWithRecentHandshake"`
	DNSListening             bool   `json:"dnsListening"`
}

// HCGServerHealth is the gateway's view of HCG Server, in HCG Server's own
// vocabulary: configured, reachable, verified working.
type HCGServerHealth struct {
	Configured       bool   `json:"configured"`
	Reachable        bool   `json:"reachable"`
	IdentityVerified bool   `json:"identityVerified"`
	DeviceLink       bool   `json:"deviceLink"`
	Detail           string `json:"detail"`
}

// GatewayHealth is the administrator's health view.
type GatewayHealth struct {
	Format       string            `json:"format"`
	GatewayID    string            `json:"gatewayId"`
	Environment  string            `json:"environment"`
	Status       string            `json:"status"` // ok | degraded | failed
	CheckedAt    time.Time         `json:"checkedAt"`
	IPForwarding bool              `json:"ipForwarding"`
	Firewall     FirewallHealth    `json:"firewall"`
	Interfaces   []InterfaceHealth `json:"interfaces"`
	HCGServer    *HCGServerHealth  `json:"hcgServer,omitempty"`
	Problems     []string          `json:"problems"`
}

// AuditEvent is one administrative event. Never contains secrets or traffic.
type AuditEvent struct {
	At        time.Time `json:"at"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Workspace string    `json:"workspace,omitempty"`
	Target    string    `json:"target,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// Health is the unauthenticated liveness answer.
type Health struct {
	Status   string `json:"status"`
	Product  string `json:"product"`
	Version  string `json:"version"`
	Protocol string `json:"protocol"`
}

// WhoAmI describes the caller of the admin API.
type WhoAmI struct {
	Subject     string              `json:"subject"`
	Authority   string              `json:"authority"`
	Permissions map[string][]string `json:"permissions"`
}
