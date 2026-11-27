// Package profile signs, verifies and validates HCG VPN profiles and
// invitations (docs/CONTRACTS.md). Signatures use Ed25519 from the Go
// standard library.
package profile

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

var b64url = base64.RawURLEncoding

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// KeyID is the lowercase hex SHA-256 of a raw Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:])
}

// EncodeSigningKey renders a signing public key as standard base64.
func EncodeSigningKey(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }

// ParseSigningKey parses a standard base64 Ed25519 public key.
func ParseSigningKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not a valid Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// Sign validates and signs a profile.
func Sign(p contracts.Profile, key ed25519.PrivateKey) (contracts.SignedProfile, error) {
	if err := Validate(p); err != nil {
		return contracts.SignedProfile{}, err
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return contracts.SignedProfile{}, err
	}
	sig := ed25519.Sign(key, payload)
	return contracts.SignedProfile{
		Format:    contracts.FormatSignedProfile,
		KeyID:     KeyID(key.Public().(ed25519.PublicKey)),
		Payload:   b64url.EncodeToString(payload),
		Signature: b64url.EncodeToString(sig),
	}, nil
}

// Verify checks a signed profile against a trusted signing key and returns
// the profile. The signature covers the exact payload bytes.
func Verify(sp contracts.SignedProfile, trusted ed25519.PublicKey) (contracts.Profile, error) {
	var p contracts.Profile
	if sp.Format != contracts.FormatSignedProfile {
		return p, fmt.Errorf("unsupported signed profile format %q", sp.Format)
	}
	if len(trusted) != ed25519.PublicKeySize {
		return p, errors.New("no trusted signing key")
	}
	if sp.KeyID != KeyID(trusted) {
		return p, errors.New("the profile was signed by a key this device does not trust")
	}
	payload, err := b64url.DecodeString(sp.Payload)
	if err != nil {
		return p, errors.New("the profile payload is not valid base64url")
	}
	sig, err := b64url.DecodeString(sp.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return p, errors.New("the profile signature is malformed")
	}
	if !ed25519.Verify(trusted, payload, sig) {
		return p, errors.New("the profile signature is not valid")
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("the profile is not valid JSON: %w", err)
	}
	if err := Validate(p); err != nil {
		return p, err
	}
	return p, nil
}

// Validate enforces the profile rules of docs/CONTRACTS.md.
func Validate(p contracts.Profile) error {
	if p.Format != contracts.FormatProfile {
		return fmt.Errorf("unsupported profile format %q", p.Format)
	}
	if p.Product != "hcg.vpn" {
		return fmt.Errorf("the profile is for product %q, not hcg.vpn", p.Product)
	}
	if p.Workspace.ID == "" || p.Device.ID == "" {
		return errors.New("the profile has no workspace or device")
	}
	if _, err := wgkey.ParsePublic(p.Gateway.PublicKey); err != nil {
		return fmt.Errorf("gateway public key: %w", err)
	}
	if _, err := wgkey.ParsePublic(p.Device.PublicKey); err != nil {
		return fmt.Errorf("device public key: %w", err)
	}
	if _, err := netip.ParseAddrPort(p.Gateway.Endpoint); err != nil {
		if h, port, ok := strings.Cut(p.Gateway.Endpoint, ":"); !ok || h == "" || port == "" {
			return errors.New("the gateway endpoint must be host:port")
		}
	}
	if len(p.Interface.Addresses) == 0 {
		return errors.New("the profile has no interface address")
	}
	for _, a := range p.Interface.Addresses {
		if _, err := netip.ParsePrefix(a); err != nil {
			return fmt.Errorf("interface address %q: %w", a, err)
		}
	}
	if p.Interface.MTU != 0 && (p.Interface.MTU < 1280 || p.Interface.MTU > 1500) {
		return errors.New("the MTU must be between 1280 and 1500")
	}
	if p.Routes.Mode != "split" {
		return fmt.Errorf("route mode %q is not offered; only split tunnelling is supported", p.Routes.Mode)
	}
	if len(p.Routes.AllowedIPs) == 0 {
		return errors.New("the profile routes nothing")
	}
	routes := map[netip.Prefix]bool{}
	for _, r := range p.Routes.AllowedIPs {
		pfx, err := netip.ParsePrefix(r)
		if err != nil {
			return fmt.Errorf("route %q: %w", r, err)
		}
		if pfx.Bits() == 0 {
			return fmt.Errorf("route %q would send all traffic through the VPN; full tunnel is not offered", r)
		}
		routes[pfx.Masked()] = true
	}
	for _, r := range p.MailRoute.AllowedIPs {
		pfx, err := netip.ParsePrefix(r)
		if err != nil {
			return fmt.Errorf("mail route %q: %w", r, err)
		}
		if !covered(pfx, routes) {
			return fmt.Errorf("mail route %q is not one of the profile's routes", r)
		}
	}
	for _, s := range p.DNS.Servers {
		if _, err := netip.ParseAddr(s); err != nil {
			return fmt.Errorf("DNS server %q: %w", s, err)
		}
	}
	for _, d := range p.DNS.MatchDomains {
		if !validDomain(d) {
			return fmt.Errorf("DNS match domain %q is not valid", d)
		}
	}
	if p.Gateway.PersistentKeepalive < 0 || p.Gateway.PersistentKeepalive > 600 {
		return errors.New("persistent keepalive must be 0..600 seconds")
	}
	return nil
}

func covered(p netip.Prefix, set map[netip.Prefix]bool) bool {
	for r := range set {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func validDomain(d string) bool { return len(d) <= 253 && domainRe.MatchString(d) }

// EncodeInvitation renders an hcgvpn1: string.
func EncodeInvitation(inv contracts.Invitation) (string, error) {
	b, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	return contracts.InvitationPrefix + b64url.EncodeToString(b), nil
}

// ParseInvitation decodes and validates an hcgvpn1: string.
func ParseInvitation(s string, now time.Time) (contracts.Invitation, error) {
	var inv contracts.Invitation
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, contracts.InvitationPrefix) {
		return inv, errors.New("not an HCG VPN invitation (expected hcgvpn1:)")
	}
	b, err := b64url.DecodeString(strings.TrimPrefix(s, contracts.InvitationPrefix))
	if err != nil {
		return inv, errors.New("the invitation is damaged (base64url)")
	}
	if err := json.Unmarshal(b, &inv); err != nil {
		return inv, errors.New("the invitation is damaged (JSON)")
	}
	if inv.V != 1 {
		return inv, fmt.Errorf("invitation version %d is not supported", inv.V)
	}
	u, err := url.Parse(inv.API)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return inv, errors.New("the invitation's management address must be https")
	}
	if !hex64.MatchString(inv.FP) {
		return inv, errors.New("the invitation has no valid TLS fingerprint")
	}
	if inv.Code == "" || inv.WS == "" {
		return inv, errors.New("the invitation is incomplete")
	}
	if !now.Before(inv.Exp) {
		return inv, errors.New("the invitation has expired; ask for a new one")
	}
	return inv, nil
}

// IsHex64 reports a 64-character lowercase hex string (fingerprints, key IDs).
func IsHex64(s string) bool { return hex64.MatchString(s) }
