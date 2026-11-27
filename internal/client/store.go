// Package client is the device side of HCG VPN: per-device key generation,
// enrollment with pinned TLS, signed profile storage, the local helper that
// owns the tunnel, status and diagnostics.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/profile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/secretfile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/version"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

// Store keeps a device's enrollments: private keys in a protected
// directory (0700/0600), signed profiles (no secrets) and pinned signing
// keys. The macOS app keeps private keys in the Keychain instead.
type Store struct {
	dir  string
	keys *secretfile.Dir
}

var wsRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,9}$`)

// DefaultHome is the CLI's data directory.
func DefaultHome() string {
	if v := os.Getenv("HCG_VPN_HOME"); v != "" {
		return v
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return "/var/lib/hcg-vpn-client"
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "hcg-vpn")
	}
	return ".hcg-vpn"
}

// OpenStore opens (creating) a client store.
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0o700); err != nil {
		return nil, err
	}
	k, err := secretfile.Open(filepath.Join(dir, "keys"))
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir, keys: k}, nil
}

func (s *Store) profilePath(ws string) string { return filepath.Join(s.dir, "profiles", ws+".hcgvpn") }
func (s *Store) pinsPath() string             { return filepath.Join(s.dir, "pins.json") }

// Pins returns workspace -> pinned signing key (base64).
func (s *Store) Pins() (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(s.pinsPath())
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(b, &m)
}

// Pin records the trusted signing key of a workspace. An existing different
// pin is never replaced silently.
func (s *Store) Pin(ws, key string, replace bool) error {
	if _, err := profile.ParseSigningKey(key); err != nil {
		return err
	}
	m, err := s.Pins()
	if err != nil {
		return err
	}
	if old, ok := m[ws]; ok && old != key && !replace {
		return fmt.Errorf("workspace %s is pinned to a different signing key; remove the workspace first if the gateway was rebuilt", ws)
	}
	m[ws] = key
	b, _ := json.MarshalIndent(m, "", "  ")
	return writeFile(s.pinsPath(), b, 0o600)
}

// SigningKey returns the pinned key of a workspace.
func (s *Store) SigningKey(ws string) (ed25519.PublicKey, string, error) {
	m, err := s.Pins()
	if err != nil {
		return nil, "", err
	}
	k, ok := m[ws]
	if !ok {
		return nil, "", fmt.Errorf("no signing key is pinned for workspace %s", ws)
	}
	pk, err := profile.ParseSigningKey(k)
	return pk, k, err
}

// SaveProfile writes a signed profile after verifying it.
func (s *Store) SaveProfile(sp contracts.SignedProfile) (contracts.Profile, error) {
	var p contracts.Profile
	// Find the workspace from the (unverified) payload only to look up the pin.
	ws, err := peekWorkspace(sp)
	if err != nil {
		return p, err
	}
	key, _, err := s.SigningKey(ws)
	if err != nil {
		return p, err
	}
	p, err = profile.Verify(sp, key)
	if err != nil {
		return p, err
	}
	b, _ := json.MarshalIndent(sp, "", "  ")
	return p, writeFile(s.profilePath(p.Workspace.ID), b, 0o600)
}

func peekWorkspace(sp contracts.SignedProfile) (string, error) {
	raw, err := decodeB64URL(sp.Payload)
	if err != nil {
		return "", errors.New("the profile payload is damaged")
	}
	var p struct {
		Workspace contracts.Ref `json:"workspace"`
	}
	if json.Unmarshal(raw, &p) != nil || !wsRe.MatchString(p.Workspace.ID) {
		return "", errors.New("the profile names no valid workspace")
	}
	return p.Workspace.ID, nil
}

// LoadProfile returns a stored signed profile and its verified content.
func (s *Store) LoadProfile(ws string) (contracts.SignedProfile, contracts.Profile, error) {
	var sp contracts.SignedProfile
	if !wsRe.MatchString(ws) {
		return sp, contracts.Profile{}, errors.New("invalid workspace name")
	}
	b, err := os.ReadFile(s.profilePath(ws))
	if err != nil {
		return sp, contracts.Profile{}, fmt.Errorf("no profile for workspace %s: %w", ws, err)
	}
	if err := json.Unmarshal(b, &sp); err != nil {
		return sp, contracts.Profile{}, err
	}
	key, _, err := s.SigningKey(ws)
	if err != nil {
		return sp, contracts.Profile{}, err
	}
	p, err := profile.Verify(sp, key)
	return sp, p, err
}

// Workspaces lists stored profiles.
func (s *Store) Workspaces() []string {
	ents, _ := os.ReadDir(filepath.Join(s.dir, "profiles"))
	var out []string
	for _, e := range ents {
		if n, ok := strings.CutSuffix(e.Name(), ".hcgvpn"); ok && wsRe.MatchString(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func keyName(ws string) string { return "device-" + ws + ".key" }

// PrivateKey returns the device key of a workspace.
func (s *Store) PrivateKey(ws string) (wgkey.PrivateKey, error) {
	b, err := s.keys.Read(keyName(ws))
	if err != nil {
		return wgkey.PrivateKey{}, fmt.Errorf("no device key for workspace %s: %w", ws, err)
	}
	return wgkey.ParsePrivate(strings.TrimSpace(string(b)))
}

func (s *Store) savePrivateKey(ws string, k wgkey.PrivateKey) error {
	return s.keys.Write(keyName(ws), []byte(k.Base64()+"\n"))
}

// Forget deletes a workspace's key, profile and pin.
func (s *Store) Forget(ws string) error {
	if !wsRe.MatchString(ws) {
		return errors.New("invalid workspace name")
	}
	var errs []error
	errs = append(errs, s.keys.Delete(keyName(ws)))
	if err := os.Remove(s.profilePath(ws)); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if m, err := s.Pins(); err == nil {
		delete(m, ws)
		b, _ := json.MarshalIndent(m, "", "  ")
		errs = append(errs, writeFile(s.pinsPath(), b, 0o600))
	}
	return errors.Join(errs...)
}

// PinnedHTTPClient returns a client that accepts only a server whose
// certificate SPKI hashes to fp. Chain validation is replaced by the pin;
// it is never disabled without one.
func PinnedHTTPClient(fp string) *http.Client {
	want := strings.ToLower(fp)
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // replaced by VerifyPeerCertificate (pin)
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no server certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			got := spki(c)
			if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				return fmt.Errorf("the management server's identity does not match the invitation (expected %s, got %s)", want, got)
			}
			return nil
		},
	}, Proxy: nil}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// EnrollOptions are the device's details.
type EnrollOptions struct {
	DeviceName string
	Platform   string
	Token      string // HCG Connect access token, when the gateway requires one
	UEM        *contracts.UEMEvidence
	Now        func() time.Time
}

// Enroll joins a workspace with an invitation: it generates a new key on
// this device, sends only the public key, verifies the signed profile and
// pins the signing key.
func (s *Store) Enroll(ctx context.Context, invitation string, o EnrollOptions) (contracts.Profile, contracts.Device, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	inv, err := profile.ParseInvitation(invitation, now())
	if err != nil {
		return contracts.Profile{}, contracts.Device{}, err
	}
	if _, err := os.Stat(s.profilePath(inv.WS)); err == nil {
		return contracts.Profile{}, contracts.Device{}, fmt.Errorf("this device is already enrolled in workspace %s; run `hcg-vpn forget --workspace %s` first", inv.WS, inv.WS)
	}
	key, err := wgkey.Generate()
	if err != nil {
		return contracts.Profile{}, contracts.Device{}, err
	}
	platform := o.Platform
	if platform == "" {
		platform = map[string]string{"darwin": "macos"}[runtime.GOOS]
		if platform == "" {
			platform = runtime.GOOS
		}
	}
	body, _ := json.Marshal(contracts.EnrollRequest{Code: inv.Code, PublicKey: key.Public().String(), DeviceName: o.DeviceName,
		Platform: platform, ClientVersion: version.Version, UEM: o.UEM})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(inv.API, "/")+"/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return contracts.Profile{}, contracts.Device{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.Token != "" {
		req.Header.Set("Authorization", "Bearer "+o.Token)
	}
	resp, err := PinnedHTTPClient(inv.FP).Do(req)
	if err != nil {
		return contracts.Profile{}, contracts.Device{}, fmt.Errorf("enrollment failed: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		var e contracts.Error
		_ = json.Unmarshal(data, &e)
		return contracts.Profile{}, contracts.Device{}, fmt.Errorf("enrollment refused (%s): %s", e.Code, e.Error)
	}
	var er contracts.EnrollResponse
	if err := json.Unmarshal(data, &er); err != nil {
		return contracts.Profile{}, contracts.Device{}, err
	}
	sk, err := profile.ParseSigningKey(er.SigningKey)
	if err != nil {
		return contracts.Profile{}, contracts.Device{}, err
	}
	p, err := profile.Verify(er.Profile, sk)
	if err != nil {
		return contracts.Profile{}, contracts.Device{}, err
	}
	if p.Workspace.ID != inv.WS || p.Device.PublicKey != key.Public().String() {
		return contracts.Profile{}, contracts.Device{}, errors.New("the gateway returned a profile for a different workspace or device")
	}
	if err := s.savePrivateKey(inv.WS, key); err != nil {
		return p, er.Device, err
	}
	if err := s.Pin(inv.WS, er.SigningKey, false); err != nil {
		return p, er.Device, err
	}
	if _, err := s.SaveProfile(er.Profile); err != nil {
		return p, er.Device, err
	}
	return p, er.Device, nil
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
