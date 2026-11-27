package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
)

const sub = "6f1c2c1e-8a1b-4c3d-9e2f-0a1b2c3d4e5f"
const clientID = "0b6a1c2d-3e4f-4a5b-8c6d-7e8f9a0b1c2d"

func token(t *testing.T, k *ecdsa.PrivateKey, iss string, claims map[string]any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	h := enc(map[string]string{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	c := map[string]any{"iss": iss, "sub": sub, "aud": "authenticated", "role": "authenticated", "client_id": clientID,
		"exp": time.Now().Add(time.Hour).Unix(), "email": "alice@hcg.test"}
	for k, v := range claims {
		c[k] = v
	}
	p := enc(c)
	d := sha256.Sum256([]byte(h + "." + p))
	r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestHCGConnect(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	allowed := map[string]bool{"vpn.connect": true}
	var gotOrg string
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256",
			"x": base64.RawURLEncoding.EncodeToString(k.X.FillBytes(make([]byte, 32))), "y": base64.RawURLEncoding.EncodeToString(k.Y.FillBytes(make([]byte, 32)))}}})
	})
	mux.HandleFunc("/api/public/ecosystem/v1/check", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		gotOrg, _ = b["org_id"].(string)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"allowed": allowed[b["feature_key"].(string)]})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	iss := srv.URL + "/auth/v1"
	raw, _ := json.Marshal(ConnectConfig{ContractVersion: ConnectContract, Issuer: iss, JWKSEndpoint: srv.URL + "/jwks", APIBaseURL: srv.URL,
		TrustedClients: []TrustedClient{{ClientID: clientID, App: "hcg.vpn"}},
		Permissions:    map[string]FeatureRef{"vpn.connect": {ProductID: "hcg.vpn", FeatureKey: "vpn.connect"}, "vpn.devices.manage": {ProductID: "hcg.vpn", FeatureKey: "vpn.devices.manage"}}})
	cfg, err := ParseConnectConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	a := NewHCGConnect(cfg, srv.Client(), nil)
	ctx := context.Background()
	p, err := a.Authenticate(ctx, token(t, k, iss, nil))
	if err != nil || p.Subject != sub {
		t.Fatal(p, err)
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
	// Token rejections.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, tok := range map[string]string{
		"wrong signer":  token(t, other, iss, nil),
		"wrong issuer":  token(t, k, "https://evil.example/auth/v1", nil),
		"expired":       token(t, k, iss, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"untrusted app": token(t, k, iss, map[string]any{"client_id": "11111111-2222-4333-8444-555555555555"}),
		"not a user":    token(t, k, iss, map[string]any{"role": "service_role"}),
		"empty":         "",
	} {
		if _, err := a.Authenticate(ctx, tok); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Not configured: fails closed.
	empty := NewHCGConnect(ConnectConfig{}, nil, nil)
	if _, err := empty.Authenticate(ctx, token(t, k, iss, nil)); err == nil || err.(*Denied).Code != "hcg_connect_not_configured" {
		t.Fatal(err)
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
