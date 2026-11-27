package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
)

// ConnectContract is the version of the hcgConnect configuration block.
const ConnectContract = "hcg.vpn.connect/1"

// Endpoint defaults, the same values HCG Server uses (HCG-Server
// internal/hcgconnect/config.go). They are public endpoints of HCG's
// identity server and website, not credentials.
const (
	DefaultIssuer           = "https://qggdyzoydveafkmjgkpq.supabase.co/auth/v1"
	DefaultJWKSEndpoint     = "https://qggdyzoydveafkmjgkpq.supabase.co/auth/v1/.well-known/jwks.json"
	DefaultAPIBaseURL       = "https://beta.hakmicapitalgroup.com"
	DefaultEcosystemAPIPath = "/api/public/ecosystem/v1"
)

// TrustedClient is a public OAuth client issued to an HCG app.
type TrustedClient struct {
	ClientID string `json:"clientId"`
	App      string `json:"app"`
}

// FeatureRef is the ERP App Access feature granting a permission.
type FeatureRef struct {
	ProductID  string `json:"productId"`
	FeatureKey string `json:"featureKey"`
}

// ConnectConfig is authority.hcgConnect in gateway.json. No secrets.
type ConnectConfig struct {
	ContractVersion  string                `json:"contractVersion"`
	Issuer           string                `json:"issuer,omitempty"`
	JWKSEndpoint     string                `json:"jwksEndpoint,omitempty"`
	APIBaseURL       string                `json:"apiBaseUrl,omitempty"`
	EcosystemAPIPath string                `json:"ecosystemApiPath,omitempty"`
	TrustedClients   []TrustedClient       `json:"trustedClients,omitempty"`
	Permissions      map[string]FeatureRef `json:"permissions,omitempty"`
}

var (
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	appRe  = regexp.MustCompile(`^hcg\.[a-z0-9.-]{1,40}$`)
	keyRe  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)
)

// ParseConnectConfig reads and validates the configuration block.
func ParseConnectConfig(raw json.RawMessage) (ConnectConfig, error) {
	var c ConnectConfig
	if len(raw) == 0 {
		return c, errors.New("authority.hcgConnect is missing")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("authority.hcgConnect: %w", err)
	}
	if c.Issuer == "" {
		c.Issuer = DefaultIssuer
	}
	if c.JWKSEndpoint == "" {
		c.JWKSEndpoint = DefaultJWKSEndpoint
	}
	if c.APIBaseURL == "" {
		c.APIBaseURL = DefaultAPIBaseURL
	}
	if c.EcosystemAPIPath == "" {
		c.EcosystemAPIPath = DefaultEcosystemAPIPath
	}
	if c.ContractVersion != ConnectContract {
		return c, fmt.Errorf("authority.hcgConnect.contractVersion must be %q", ConnectContract)
	}
	for name, v := range map[string]string{"issuer": c.Issuer, "jwksEndpoint": c.JWKSEndpoint, "apiBaseUrl": c.APIBaseURL} {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || u.User != nil {
			return c, fmt.Errorf("%s is not a valid URL", name)
		}
		local := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"
		if u.Scheme != "https" && !(u.Scheme == "http" && local) {
			return c, fmt.Errorf("%s must use https", name)
		}
	}
	for _, tc := range c.TrustedClients {
		if !uuidRe.MatchString(tc.ClientID) || !appRe.MatchString(tc.App) {
			return c, fmt.Errorf("trustedClients: %q/%q is not an issued client ID and HCG app", tc.ClientID, tc.App)
		}
	}
	known := map[string]bool{}
	for _, p := range Permissions {
		known[p] = true
	}
	for p, f := range c.Permissions {
		if !known[p] {
			return c, fmt.Errorf("permissions: unknown VPN permission %q", p)
		}
		if !keyRe.MatchString(f.ProductID) || !keyRe.MatchString(f.FeatureKey) {
			return c, fmt.Errorf("permissions: %s needs productId and featureKey", p)
		}
	}
	return c, nil
}

// HCGConnect is the production authority.
type HCGConnect struct {
	cfg  ConnectConfig
	http *http.Client
	now  func() time.Time

	mu        sync.Mutex
	keys      map[string]*ecdsa.PublicKey
	fetchedAt time.Time
	cache     map[string]cacheEntry
}

type cacheEntry struct {
	err     error
	expires time.Time
}

// Cache lifetimes. Allowed answers are cached briefly so revocation in ERP
// takes effect within a minute; outages are never cached.
const (
	JWKSCacheTTL  = 10 * time.Minute
	AllowCacheTTL = 60 * time.Second
	DenyCacheTTL  = 30 * time.Second
)

// NewHCGConnect returns the production authority.
func NewHCGConnect(cfg ConnectConfig, hc *http.Client, now func() time.Time) *HCGConnect {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	if now == nil {
		now = time.Now
	}
	return &HCGConnect{cfg: cfg, http: hc, now: now, cache: map[string]cacheEntry{}}
}

// Mode implements Authorizer.
func (*HCGConnect) Mode() string { return model.AuthorityHCGConnect }

// EnrollmentNeedsToken implements Authorizer.
func (*HCGConnect) EnrollmentNeedsToken() bool { return true }

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func (h *HCGConnect) fetchKeys(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.cfg.JWKSEndpoint, nil)
	if err != nil {
		return err
	}
	resp, err := h.http.Do(req)
	if err != nil {
		return deny(http.StatusServiceUnavailable, "hcg_unavailable", "HCG Connect signing keys could not be fetched")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return deny(http.StatusServiceUnavailable, "hcg_unavailable", fmt.Sprintf("HCG Connect signing keys could not be fetched (HTTP %d)", resp.StatusCode))
	}
	var set struct {
		Keys []struct {
			Kty, Crv, X, Y, Kid, Alg, Use string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return deny(http.StatusServiceUnavailable, "hcg_unavailable", "HCG Connect signing keys are not valid JSON")
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || (k.Alg != "" && k.Alg != "ES256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, e1 := b64(k.X)
		y, e2 := b64(k.Y)
		if e1 != nil || e2 != nil || len(x) != 32 || len(y) != 32 {
			continue
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) { //nolint:staticcheck // validating untrusted key material
			continue
		}
		keys[k.Kid] = pub
	}
	h.mu.Lock()
	h.keys, h.fetchedAt = keys, h.now()
	h.mu.Unlock()
	return nil
}

func (h *HCGConnect) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	h.mu.Lock()
	k, ok := h.keys[kid]
	fresh := h.keys != nil && h.now().Sub(h.fetchedAt) < JWKSCacheTTL
	h.mu.Unlock()
	if ok && fresh {
		return k, nil
	}
	if err := h.fetchKeys(ctx); err != nil {
		return nil, err
	}
	h.mu.Lock()
	k, ok = h.keys[kid]
	h.mu.Unlock()
	if !ok {
		return nil, deny(http.StatusUnauthorized, "unauthorized", "the token was not signed by a current HCG Connect key")
	}
	return k, nil
}

// Authenticate verifies an HCG Connect access token (ES256, issuer, audience
// "authenticated", expiry, trusted client).
func (h *HCGConnect) Authenticate(ctx context.Context, token string) (Principal, error) {
	bad := func(msg string) (Principal, error) {
		return Principal{}, deny(http.StatusUnauthorized, "unauthorized", msg)
	}
	if len(h.cfg.TrustedClients) == 0 {
		return Principal{}, deny(http.StatusServiceUnavailable, "hcg_connect_not_configured", "HCG Connect is not configured on this gateway: no HCG app client is trusted yet")
	}
	if token == "" {
		return bad("an HCG Connect access token is required")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 8192 {
		return bad("the HCG Connect token is malformed")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return bad("the HCG Connect token is malformed")
	}
	var hdr struct{ Alg, Kid string }
	if json.Unmarshal(hb, &hdr) != nil || hdr.Alg != "ES256" {
		return bad("the HCG Connect token must be signed with ES256")
	}
	sig, err := b64(parts[2])
	if err != nil || len(sig) != 64 {
		return bad("the HCG Connect token signature is malformed")
	}
	pub, err := h.key(ctx, hdr.Kid)
	if err != nil {
		return Principal{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return bad("the HCG Connect token signature is not valid")
	}
	pb, err := b64(parts[1])
	if err != nil {
		return bad("the HCG Connect token is malformed")
	}
	var c struct {
		Iss      string          `json:"iss"`
		Sub      string          `json:"sub"`
		Aud      json.RawMessage `json:"aud"`
		Exp      *float64        `json:"exp"`
		Nbf      *float64        `json:"nbf"`
		Role     string          `json:"role"`
		ClientID string          `json:"client_id"`
		Email    string          `json:"email"`
	}
	if json.Unmarshal(pb, &c) != nil {
		return bad("the HCG Connect token claims are malformed")
	}
	now := h.now()
	const leeway = 60 * time.Second
	switch {
	case c.Iss != h.cfg.Issuer:
		return bad("the token was not issued by HCG Connect")
	case !audience(c.Aud, "authenticated") || c.Role != "authenticated":
		return bad("the token is not an HCG Connect user access token")
	case !uuidRe.MatchString(c.Sub):
		return bad("the token has no valid account subject")
	case c.Exp == nil || now.After(time.Unix(int64(*c.Exp), 0).Add(leeway)):
		return bad("the HCG Connect access token has expired")
	case c.Nbf != nil && now.Add(leeway).Before(time.Unix(int64(*c.Nbf), 0)):
		return bad("the token is not valid yet")
	}
	app := ""
	for _, tc := range h.cfg.TrustedClients {
		if strings.EqualFold(tc.ClientID, c.ClientID) {
			app = tc.App
		}
	}
	if app == "" {
		return Principal{}, deny(http.StatusForbidden, "forbidden", "this token was issued to an application this gateway does not accept")
	}
	return Principal{Subject: strings.ToLower(c.Sub), Email: c.Email, App: app, Authority: model.AuthorityHCGConnect, token: token}, nil
}

func audience(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

// Check asks ERP App Access (POST {api}/check) with the caller's own token
// whether the account holds the feature mapped to perm in the workspace's
// organisation. Anything but an explicit "allowed": true denies.
func (h *HCGConnect) Check(ctx context.Context, p Principal, ws model.WorkspaceConfig, perm string) error {
	f, ok := h.cfg.Permissions[perm]
	if !ok || f.ProductID == "" || f.FeatureKey == "" {
		return deny(http.StatusForbidden, "permission_not_configured",
			fmt.Sprintf("no ERP App Access feature is configured for %s on this gateway; nothing is allowed without one", perm))
	}
	if ws.OrgID == "" {
		return deny(http.StatusForbidden, "permission_not_configured", fmt.Sprintf("workspace %s has no HCG organisation (orgId); nothing is allowed", ws.ID))
	}
	key := strings.Join([]string{p.Subject, ws.OrgID, f.ProductID, f.FeatureKey}, "|")
	now := h.now()
	h.mu.Lock()
	if e, ok := h.cache[key]; ok && now.Before(e.expires) {
		h.mu.Unlock()
		return e.err
	}
	h.mu.Unlock()

	body, _ := json.Marshal(map[string]any{"org_id": ws.OrgID, "product_id": f.ProductID, "feature_key": f.FeatureKey})
	u := strings.TrimRight(h.cfg.APIBaseURL, "/") + h.cfg.EcosystemAPIPath + "/check"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.http.Do(req)
	if err != nil {
		return deny(http.StatusServiceUnavailable, "hcg_unavailable", "HCG could not be reached to check this permission; nothing was allowed")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var result error
	switch resp.StatusCode {
	case http.StatusOK:
		var r struct {
			Allowed bool   `json:"allowed"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &r)
		if !r.Allowed {
			msg := r.Message
			if msg == "" {
				msg = "your HCG account does not have this permission (ERP App Access)"
			}
			result = deny(http.StatusForbidden, "permission_denied", msg)
		}
	case http.StatusUnauthorized:
		return deny(http.StatusUnauthorized, "unauthorized", "HCG did not accept the session; sign in again")
	case http.StatusForbidden:
		result = deny(http.StatusForbidden, "permission_denied", "HCG denied this permission")
	default:
		return deny(http.StatusServiceUnavailable, "hcg_unavailable", fmt.Sprintf("HCG could not check this permission (HTTP %d); nothing was allowed", resp.StatusCode))
	}
	ttl := AllowCacheTTL
	if result != nil {
		ttl = DenyCacheTTL
	}
	h.mu.Lock()
	h.cache[key] = cacheEntry{err: result, expires: now.Add(ttl)}
	h.mu.Unlock()
	return result
}
