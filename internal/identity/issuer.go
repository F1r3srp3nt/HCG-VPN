package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// MigrationContract is the HCG identity contract this implementation follows
// (F1r3srp3nt/HCG-Migration, docs/migration/contract/v1/). Its trusted-issuer
// rules (§3) are implemented here as a port of the website's
// src/lib/identity/trusted-issuer.server.ts.
const MigrationContract = "hcg.migration.contract@1.0.4"

// PreMigrationIssuer is HCG's Lovable-managed issuer that is being replaced.
// It is named only so that it can be refused: contract §3.4 forbids it for any
// new production configuration and, after cutover, everywhere; HCG VPN never
// accepts it. It is never a default.
const PreMigrationIssuer = "https://qggdyzoydveafkmjgkpq.supabase.co/auth/v1"

// IssuerPaths are the endpoint paths relative to the issuer (contract §3.2).
var IssuerPaths = map[string]string{
	"authorization_endpoint": "/oauth/authorize",
	"token_endpoint":         "/oauth/token",
	"jwks_uri":               "/.well-known/jwks.json",
	"userinfo_endpoint":      "/oauth/userinfo",
	"registration_endpoint":  "/oauth/clients/register",
}

var requiredEndpoints = []string{"authorization_endpoint", "token_endpoint", "jwks_uri"}

var asymmetricAlgs = []string{"ES256", "RS256"}

var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "k"}

const maxDiscoveryBytes = 256 << 10

// IssuerError is a trusted-issuer failure. Every one of them fails closed.
type IssuerError struct {
	Code     string // issuer_not_configured | issuer_invalid | discovery_unreachable | discovery_untrusted | jwks_unreachable | jwks_untrusted
	Problems []string
}

func (e *IssuerError) Error() string {
	if len(e.Problems) == 0 {
		return e.Code
	}
	return e.Code + ": " + strings.Join(e.Problems, "; ")
}

func isLoopbackHTTP(u *url.URL) bool {
	h := u.Hostname()
	return u.Scheme == "http" && (h == "127.0.0.1" || h == "localhost" || h == "::1")
}

// ParseIssuer normalizes and checks an issuer value: https (http only on
// loopback, for local tests), no credentials, query or fragment, path ending
// exactly in /auth/v1 without a trailing slash. The pre-migration issuer is
// always refused; in production loopback issuers are refused too.
func ParseIssuer(value string, production bool) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", &IssuerError{Code: "issuer_not_configured", Problems: []string{
			"no issuer is pinned; use the issuer that " + MigrationContract + " (or later) publishes for this environment"}}
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" {
		return "", &IssuerError{Code: "issuer_invalid", Problems: []string{"not a URL"}}
	}
	var p []string
	if u.Scheme != "https" && !isLoopbackHTTP(u) {
		p = append(p, "issuer must use https")
	}
	if u.User != nil {
		p = append(p, "issuer must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(v, "?") || strings.HasSuffix(v, "#") {
		p = append(p, "issuer must not contain a query or fragment")
	}
	if !strings.HasSuffix(u.Path, "/auth/v1") {
		p = append(p, "issuer path must end in /auth/v1 without a trailing slash")
	}
	issuer := u.Scheme + "://" + u.Host + u.Path
	if issuer == PreMigrationIssuer {
		// HCG VPN is a new registration: it is made only against the
		// post-migration issuer, in every environment (§3.4).
		p = append(p, "the pre-migration HCG issuer is never accepted by HCG VPN ("+MigrationContract+" §3.4); pin the issuer the contract publishes for this environment")
	}
	if production {
		if u.Scheme != "https" {
			p = append(p, "production issuers must use https")
		}
	}
	if len(p) > 0 {
		return "", &IssuerError{Code: "issuer_invalid", Problems: p}
	}
	return issuer, nil
}

func stringList(v any) []string {
	a, _ := v.([]any)
	var out []string
	for _, x := range a {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// DiscoveryProblems checks a discovery document against the pinned issuer
// (empty = trusted). In production, dynamic client registration must be off.
func DiscoveryProblems(md map[string]any, issuer string, production bool) []string {
	var p []string
	if md["issuer"] != issuer {
		p = append(p, fmt.Sprintf("issuer is %q, expected %s", md["issuer"], issuer))
	}
	keys := make([]string, 0, len(IssuerPaths))
	for k := range IssuerPaths {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v, present := md[k]
		if !present && !slices.Contains(requiredEndpoints, k) {
			continue
		}
		if v != issuer+IssuerPaths[k] {
			p = append(p, fmt.Sprintf("%s is %v, expected %s%s", k, v, issuer, IssuerPaths[k]))
		}
	}
	if !slices.Contains(stringList(md["code_challenge_methods_supported"]), "S256") {
		p = append(p, "PKCE S256 not offered")
	}
	grants := stringList(md["grant_types_supported"])
	for _, g := range []string{"authorization_code", "refresh_token"} {
		if !slices.Contains(grants, g) {
			p = append(p, "grant "+g+" not offered")
		}
	}
	if rt, ok := md["response_types_supported"]; ok && !slices.Contains(stringList(rt), "code") {
		p = append(p, "response type code not offered")
	}
	if !slices.Contains(stringList(md["scopes_supported"]), "openid") {
		p = append(p, "scope openid not offered")
	}
	if algs, ok := md["id_token_signing_alg_values_supported"]; ok {
		if !slices.ContainsFunc(stringList(algs), func(a string) bool { return slices.Contains(asymmetricAlgs, a) }) {
			p = append(p, "no asymmetric ID token signing algorithm offered")
		}
	}
	if production {
		if _, ok := md["registration_endpoint"]; ok {
			p = append(p, "dynamic client registration must be off on a production issuer ("+MigrationContract+" §3.5)")
		}
	}
	return p
}

// verifyKey is a public signing key from the trusted key set.
type verifyKey struct {
	alg string // ES256 | RS256 (from kty)
	ec  *ecdsa.PublicKey
	rsa *rsa.PublicKey
}

// ParseJWKS checks a key set (public EC P-256 / RSA signing keys only,
// unique kid, no private or symmetric material) and returns its keys by kid.
// Any problem rejects the whole set.
func ParseJWKS(data []byte) (map[string]verifyKey, []string) {
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, []string{"key set is not valid JSON"}
	}
	if len(set.Keys) == 0 {
		return nil, []string{"key set has no keys"}
	}
	if len(set.Keys) > 20 {
		return nil, []string{"key set has more than 20 keys"}
	}
	out := map[string]verifyKey{}
	seen := map[string]bool{}
	var p []string
	str := func(k map[string]any, n string) string { s, _ := k[n].(string); return s }
	for i, k := range set.Keys {
		kid := str(k, "kid")
		switch {
		case kid == "":
			p = append(p, fmt.Sprintf("key %d has no kid", i))
		case seen[kid]:
			p = append(p, "duplicate kid "+kid)
		}
		seen[kid] = true
		for _, m := range privateJWKMembers {
			if _, ok := k[m]; ok {
				p = append(p, fmt.Sprintf("key %d contains private or symmetric key material", i))
				break
			}
		}
		if a, ok := k["alg"]; ok && !slices.Contains(asymmetricAlgs, fmt.Sprint(a)) {
			p = append(p, fmt.Sprintf("key %d has unsupported alg %v", i, a))
		}
		if u, ok := k["use"]; ok && u != "sig" {
			p = append(p, fmt.Sprintf("key %d is not a signing key", i))
		}
		var vk verifyKey
		switch str(k, "kty") {
		case "EC":
			x, e1 := b64(str(k, "x"))
			y, e2 := b64(str(k, "y"))
			pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			if str(k, "crv") != "P-256" || e1 != nil || e2 != nil || len(x) != 32 || len(y) != 32 ||
				!pub.Curve.IsOnCurve(pub.X, pub.Y) { //nolint:staticcheck // validating untrusted key material
				p = append(p, fmt.Sprintf("key %d is not a P-256 public key", i))
				continue
			}
			vk = verifyKey{alg: "ES256", ec: pub}
		case "RSA":
			n, e1 := b64(str(k, "n"))
			e, e2 := b64(str(k, "e"))
			if e1 != nil || e2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
				p = append(p, fmt.Sprintf("key %d is not an RSA public key of at least 2048 bits", i))
				continue
			}
			vk = verifyKey{alg: "RS256", rsa: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}}
		default:
			p = append(p, fmt.Sprintf("key %d has unsupported kty %q", i, str(k, "kty")))
			continue
		}
		if kid != "" {
			out[kid] = vk
		}
	}
	if len(p) > 0 {
		return nil, p
	}
	return out, nil
}

// TrustedKeys fetches the pinned issuer's discovery document, validates it,
// then fetches and validates its key set. Redirects are refused.
func TrustedKeys(ctx context.Context, hc *http.Client, issuer string, production bool) (map[string]verifyKey, error) {
	md := map[string]any{}
	b, err := fetchJSON(ctx, hc, issuer+"/.well-known/openid-configuration")
	if err != nil {
		return nil, &IssuerError{Code: "discovery_unreachable", Problems: []string{err.Error()}}
	}
	if json.Unmarshal(b, &md) != nil {
		return nil, &IssuerError{Code: "discovery_unreachable", Problems: []string{"discovery is not a JSON object"}}
	}
	if p := DiscoveryProblems(md, issuer, production); len(p) > 0 {
		return nil, &IssuerError{Code: "discovery_untrusted", Problems: p}
	}
	kb, err := fetchJSON(ctx, hc, md["jwks_uri"].(string))
	if err != nil {
		return nil, &IssuerError{Code: "jwks_unreachable", Problems: []string{err.Error()}}
	}
	keys, p := ParseJWKS(kb)
	if len(p) > 0 {
		return nil, &IssuerError{Code: "jwks_untrusted", Problems: p}
	}
	return keys, nil
}

func fetchJSON(ctx context.Context, hc *http.Client, u string) ([]byte, error) {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") }
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s not reachable", u)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBytes+1))
	if err != nil || len(b) > maxDiscoveryBytes {
		return nil, fmt.Errorf("%s answer too large or unreadable", u)
	}
	return b, nil
}

// verify checks a JWS signature over signingInput with a trusted key.
func (k verifyKey) verify(alg string, digest []byte, sig []byte) bool {
	if alg != k.alg {
		return false
	}
	switch alg {
	case "ES256":
		return len(sig) == 64 && ecdsa.Verify(k.ec, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	case "RS256":
		return rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, digest, sig) == nil
	}
	return false
}
