package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
)

const sub = "6f1c2c1e-8a1b-4c3d-9e2f-0a1b2c3d4e5f"
const clientID = "0b6a1c2d-3e4f-4a5b-8c6d-7e8f9a0b1c2d"

var enc = base64.RawURLEncoding

func signES(t *testing.T, k *ecdsa.PrivateKey, kid, iss string, claims map[string]any) string {
	return sign(t, "ES256", kid, iss, claims, func(d []byte) []byte {
		r, s, err := ecdsa.Sign(rand.Reader, k, d)
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig
	})
}

func signRS(t *testing.T, k *rsa.PrivateKey, kid, iss string, claims map[string]any) string {
	return sign(t, "RS256", kid, iss, claims, func(d []byte) []byte {
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	})
}

func sign(t *testing.T, alg, kid, iss string, claims map[string]any, f func([]byte) []byte) string {
	j := func(v any) string { b, _ := json.Marshal(v); return enc.EncodeToString(b) }
	h := j(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	c := map[string]any{"iss": iss, "sub": sub, "aud": "authenticated", "role": "authenticated", "client_id": clientID,
		"exp": time.Now().Add(time.Hour).Unix(), "email": "alice@hcg.test"}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	p := j(c)
	d := sha256.Sum256([]byte(h + "." + p))
	return h + "." + p + "." + enc.EncodeToString(f(d[:]))
}

// fakeIssuer serves discovery, a key set and ERP /check like HCG Connect.
type fakeIssuer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	md   map[string]any
	jwks map[string]any
}

func (f *fakeIssuer) issuer() string { return f.srv.URL + "/auth/v1" }

func newFakeIssuer(t *testing.T, ec *ecdsa.PrivateKey, rk *rsa.PrivateKey, allowed map[string]bool, gotOrg *string) *fakeIssuer {
	f := &fakeIssuer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/v1/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(f.md)
	})
	mux.HandleFunc("/auth/v1/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(f.jwks)
	})
	mux.HandleFunc("/api/public/ecosystem/v1/check", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		*gotOrg, _ = b["org_id"].(string)
		json.NewEncoder(w).Encode(map[string]any{"allowed": allowed[b["feature_key"].(string)]})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	iss := f.issuer()
	f.md = map[string]any{"issuer": iss, "authorization_endpoint": iss + "/oauth/authorize", "token_endpoint": iss + "/oauth/token",
		"jwks_uri": iss + "/.well-known/jwks.json", "userinfo_endpoint": iss + "/oauth/userinfo",
		"code_challenge_methods_supported": []string{"S256", "plain"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"response_types_supported": []string{"code"}, "scopes_supported": []string{"openid", "profile", "email"},
		"id_token_signing_alg_values_supported": []string{"ES256", "RS256"}}
	f.jwks = map[string]any{"keys": []map[string]any{
		{"kty": "EC", "crv": "P-256", "kid": "ec1", "alg": "ES256", "use": "sig", "x": enc.EncodeToString(ec.X.FillBytes(make([]byte, 32))), "y": enc.EncodeToString(ec.Y.FillBytes(make([]byte, 32)))},
		{"kty": "RSA", "kid": "rsa1", "alg": "RS256", "n": enc.EncodeToString(rk.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(rk.E)).Bytes())},
	}}
	return f
}

func connectCfg(t *testing.T, iss, api string, production bool) ConnectConfig {
	raw, _ := json.Marshal(map[string]any{"contractVersion": ConnectContract, "issuer": iss, "apiBaseUrl": api,
		"trustedClients": []TrustedClient{{ClientID: clientID, App: "hcg.vpn"}},
		"permissions":    map[string]FeatureRef{"vpn.connect": {ProductID: "hcg.vpn", FeatureKey: "vpn.connect"}, "vpn.devices.manage": {ProductID: "hcg.vpn", FeatureKey: "vpn.devices.manage"}}})
	c, err := ParseConnectConfig(raw, production)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHCGConnect(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	var gotOrg string
	f := newFakeIssuer(t, ec, rk, map[string]bool{"vpn.connect": true}, &gotOrg)
	iss := f.issuer()
	a := NewHCGConnect(connectCfg(t, iss, f.srv.URL, false), f.srv.Client(), nil)
	ctx := context.Background()
	if err := a.Qualify(ctx); err != nil {
		t.Fatal(err)
	}
	p, err := a.Authenticate(ctx, signES(t, ec, "ec1", iss, nil))
	if err != nil || p.Subject != sub {
		t.Fatal(p, err)
	}
	if _, err := a.Authenticate(ctx, signRS(t, rk, "rsa1", iss, map[string]any{"role": nil})); err != nil {
		t.Fatal("RS256 token without role claim:", err)
	}
	ws := model.WorkspaceConfig{ID: "unimatch", OrgID: "org-unimatch"}
	if err := a.Check(ctx, p, ws, PermConnect); err != nil || gotOrg != "org-unimatch" {
		t.Fatal(err, gotOrg)
	}
	if err := a.Check(ctx, p, ws, PermDevicesManage); err == nil {
		t.Fatal("ERP denial ignored")
	}
	if err := a.Check(ctx, p, ws, PermGatewaysAdmin); err == nil || err.(*Denied).Code != "permission_not_configured" {
		t.Fatal("unmapped permission must fail closed", err)
	}
	if err := a.Check(ctx, p, model.WorkspaceConfig{ID: "x"}, PermConnect); err == nil {
		t.Fatal("workspace without organisation must fail closed")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, tok := range map[string]string{
		"wrong signer":      signES(t, other, "ec1", iss, nil),
		"unknown kid":       signES(t, other, "evil", iss, nil),
		"alg/key mismatch":  signES(t, ec, "rsa1", iss, nil),
		"pre-migration iss": signES(t, ec, "ec1", PreMigrationIssuer, nil),
		"other issuer":      signES(t, ec, "ec1", "https://evil.example/auth/v1", nil),
		"expired":           signES(t, ec, "ec1", iss, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"untrusted app":     signES(t, ec, "ec1", iss, map[string]any{"client_id": "11111111-2222-4333-8444-555555555555"}),
		"service role":      signES(t, ec, "ec1", iss, map[string]any{"role": "service_role"}),
		"wrong audience":    signES(t, ec, "ec1", iss, map[string]any{"aud": clientID}),
		"non-UUID subject":  signES(t, ec, "ec1", iss, map[string]any{"sub": "alice"}),
		"empty":             "",
	} {
		if _, err := a.Authenticate(ctx, tok); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A symmetric (HS256) header over an otherwise valid token is refused.
	parts := strings.Split(signES(t, ec, "ec1", iss, nil), ".")
	hs := enc.EncodeToString([]byte(`{"alg":"HS256","kid":"ec1","typ":"JWT"}`)) + "." + parts[1] + "." + parts[2]
	if _, err := a.Authenticate(ctx, hs); err == nil || !strings.Contains(err.Error(), "ES256 or RS256") {
		t.Errorf("HS256 accepted or refused for the wrong reason: %v", err)
	}
	// Discovery that stops validating: every token is refused (fail closed).
	f.mu.Lock()
	f.md["issuer"] = "https://evil.example/auth/v1"
	f.mu.Unlock()
	b := NewHCGConnect(connectCfg(t, iss, f.srv.URL, false), f.srv.Client(), nil)
	if _, err := b.Authenticate(ctx, signES(t, ec, "ec1", iss, nil)); err == nil || err.(*Denied).Code != "hcg_unavailable" {
		t.Fatal("untrusted discovery must refuse tokens:", err)
	}
	// Not configured: fails closed.
	empty := NewHCGConnect(ConnectConfig{}, nil, nil)
	if _, err := empty.Authenticate(ctx, signES(t, ec, "ec1", iss, nil)); err == nil || err.(*Denied).Code != "hcg_connect_not_configured" {
		t.Fatal(err)
	}
}

func TestParseIssuerAndConfig(t *testing.T) {
	ok := []string{"https://pkpbtkucqecpuphcwouz.supabase.co/auth/v1", "https://auth.example.com/auth/v1", "http://127.0.0.1:9999/auth/v1"}
	for _, s := range ok {
		if _, err := ParseIssuer(s, false); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{"", PreMigrationIssuer, PreMigrationIssuer + " ", "http://auth.example.com/auth/v1", "https://auth.example.com/auth/v1/",
		"https://auth.example.com/auth", "https://u:p@auth.example.com/auth/v1", "https://auth.example.com/auth/v1?x=1"}
	for _, s := range bad {
		if _, err := ParseIssuer(s, false); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if _, err := ParseIssuer("http://127.0.0.1:9999/auth/v1", true); err == nil {
		t.Error("loopback issuer accepted in production")
	}
	// No defaults: an hcgConnect block without an issuer is refused, and so
	// is the old contract version and the removed jwksEndpoint setting.
	for name, raw := range map[string]string{
		"no issuer":        `{"contractVersion":"hcg.vpn.connect/2"}`,
		"old contract":     `{"contractVersion":"hcg.vpn.connect/1","issuer":"https://auth.example.com/auth/v1"}`,
		"jwksEndpoint set": `{"contractVersion":"hcg.vpn.connect/2","issuer":"https://auth.example.com/auth/v1","jwksEndpoint":"https://x/jwks"}`,
		"pre-migration":    `{"contractVersion":"hcg.vpn.connect/2","issuer":"` + PreMigrationIssuer + `"}`,
	} {
		if _, err := ParseConnectConfig(json.RawMessage(raw), false); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDiscoveryAndKeyRules(t *testing.T) {
	iss := "https://auth.example.com/auth/v1"
	good := func() map[string]any {
		return map[string]any{"issuer": iss, "authorization_endpoint": iss + "/oauth/authorize", "token_endpoint": iss + "/oauth/token",
			"jwks_uri": iss + "/.well-known/jwks.json", "code_challenge_methods_supported": []any{"S256"},
			"grant_types_supported": []any{"authorization_code", "refresh_token"}, "scopes_supported": []any{"openid"}}
	}
	if p := DiscoveryProblems(good(), iss, true); len(p) != 0 {
		t.Fatal(p)
	}
	for name, mut := range map[string]func(m map[string]any){
		"issuer differs":   func(m map[string]any) { m["issuer"] = iss + "/" },
		"token moved":      func(m map[string]any) { m["token_endpoint"] = "https://evil.example/token" },
		"jwks elsewhere":   func(m map[string]any) { m["jwks_uri"] = "https://evil.example/jwks.json" },
		"no S256":          func(m map[string]any) { m["code_challenge_methods_supported"] = []any{"plain"} },
		"no refresh grant": func(m map[string]any) { m["grant_types_supported"] = []any{"authorization_code"} },
		"no openid":        func(m map[string]any) { m["scopes_supported"] = []any{"email"} },
		"symmetric only":   func(m map[string]any) { m["id_token_signing_alg_values_supported"] = []any{"HS256"} },
		"registration on":  func(m map[string]any) { m["registration_endpoint"] = iss + "/oauth/clients/register" },
	} {
		m := good()
		mut(m)
		if p := DiscoveryProblems(m, iss, true); len(p) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := enc.EncodeToString(ec.X.FillBytes(make([]byte, 32))), enc.EncodeToString(ec.Y.FillBytes(make([]byte, 32)))
	keyset := func(keys ...string) []byte { return []byte(`{"keys":[` + strings.Join(keys, ",") + `]}`) }
	ecKey := `{"kty":"EC","crv":"P-256","kid":"a","x":"` + x + `","y":"` + y + `"}`
	if _, p := ParseJWKS(keyset(ecKey)); len(p) != 0 {
		t.Fatal(p)
	}
	for name, ks := range map[string][]byte{
		"empty":         keyset(),
		"private EC":    keyset(strings.Replace(ecKey, `"kid"`, `"d":"AAAA","kid"`, 1)),
		"symmetric":     keyset(`{"kty":"oct","kid":"s","k":"c2VjcmV0"}`),
		"duplicate kid": keyset(ecKey, ecKey),
		"no kid":        keyset(strings.Replace(ecKey, `"kid":"a",`, ``, 1)),
		"P-384":         keyset(strings.Replace(ecKey, "P-256", "P-384", 1)),
		"enc key":       keyset(strings.Replace(ecKey, `"kid"`, `"use":"enc","kid"`, 1)),
	} {
		if _, p := ParseJWKS(ks); len(p) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLocalAdmin(t *testing.T) {
	l := NewLocalAdmin("secret-token")
	if _, err := l.Authenticate(context.Background(), "secret-token"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Authenticate(context.Background(), "secret-tokeN"); err == nil {
		t.Fatal("wrong token accepted")
	}
}
