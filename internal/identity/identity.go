// Package identity decides who may administer workspaces and enroll
// devices. HCG VPN establishes no identity authority of its own:
//
//   - In production it is a resource server for central HCG Connect: it
//     verifies HCG Connect access tokens (ES256, JWKS) and asks ERP App
//     Access whether the account holds the feature mapped to each VPN
//     permission, scoped to the workspace's HCG organisation. This mirrors
//     HCG Server's integration (HCG-Server internal/hcgconnect) and fails
//     closed whenever something is not configured or HCG is unavailable.
//   - In the TEST environment only, a per-gateway administrator token
//     ("local administration") stands in. It is refused in production and
//     never grants anything outside this gateway.
package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"

	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
)

// VPN permissions. Each maps to one ERP App Access feature (proposed keys in
// docs/HCG-CONNECT-VPN-REGISTRATION.md; none is registered yet).
const (
	PermConnect             = "vpn.connect"              // enroll a device and connect to a workspace
	PermDevicesManage       = "vpn.devices.manage"       // list and revoke devices in a workspace
	PermCollaboratorsInvite = "vpn.collaborators.invite" // invite and remove collaborators
	PermGatewaysAdmin       = "vpn.gateways.admin"       // gateway health, audit, configuration
)

// Permissions lists every permission.
var Permissions = []string{PermConnect, PermDevicesManage, PermCollaboratorsInvite, PermGatewaysAdmin}

// Principal is an authenticated caller.
type Principal struct {
	Subject   string
	Email     string
	App       string
	Authority string
	token     string
}

// Denied is an authorization failure with a stable code.
type Denied struct {
	Status int
	Code   string
	Msg    string
}

func (d *Denied) Error() string { return d.Msg }

func deny(status int, code, msg string) error { return &Denied{Status: status, Code: code, Msg: msg} }

// Authorizer authenticates callers and checks permissions.
type Authorizer interface {
	Mode() string
	// Authenticate verifies a bearer token.
	Authenticate(ctx context.Context, bearer string) (Principal, error)
	// Check returns nil only if p holds perm in workspace ws.
	Check(ctx context.Context, p Principal, ws model.WorkspaceConfig, perm string) error
	// EnrollmentNeedsToken reports whether enrollment requires a signed-in
	// person in addition to the invitation code.
	EnrollmentNeedsToken() bool
}

// LocalAdmin is the TEST-environment authority.
type LocalAdmin struct {
	tokenHash [32]byte
}

// NewLocalAdmin returns the local authority for a token.
func NewLocalAdmin(token string) *LocalAdmin {
	return &LocalAdmin{tokenHash: sha256.Sum256([]byte(token))}
}

// Mode implements Authorizer.
func (*LocalAdmin) Mode() string { return model.AuthorityLocal }

// Authenticate implements Authorizer (constant-time comparison).
func (l *LocalAdmin) Authenticate(_ context.Context, bearer string) (Principal, error) {
	if bearer == "" {
		return Principal{}, deny(http.StatusUnauthorized, "unauthorized", "an administrator token is required")
	}
	h := sha256.Sum256([]byte(bearer))
	if subtle.ConstantTimeCompare(h[:], l.tokenHash[:]) != 1 {
		return Principal{}, deny(http.StatusUnauthorized, "unauthorized", "the administrator token is not valid")
	}
	return Principal{Subject: "local-admin", Authority: model.AuthorityLocal}, nil
}

// Check implements Authorizer: the TEST administrator holds every permission
// on this gateway only.
func (*LocalAdmin) Check(context.Context, Principal, model.WorkspaceConfig, string) error { return nil }

// EnrollmentNeedsToken implements Authorizer.
func (*LocalAdmin) EnrollmentNeedsToken() bool { return false }
