package mgmt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
	"github.com/f1r3srp3nt/hcg-vpn/internal/secretfile"
)

// Secret file names in the gateway key directory.
const (
	SigningKeyFile = "profile-signing.ed25519" // base64 Ed25519 seed
	TLSKeyFile     = "management-tls.key"      // PEM EC private key
	TLSCertFile    = "management-tls.crt"      // PEM certificate (public, kept alongside)
	AdminTokenFile = "admin-token"             // TEST environment administrator token
)

// Keys holds the management secrets.
type Keys struct {
	Signing        ed25519.PrivateKey
	TLS            tls.Certificate
	TLSFingerprint string // SHA-256 SPKI hex
	AdminToken     string // empty unless local administration
}

// LoadOrCreateKeys loads the management keys, creating missing ones.
func LoadOrCreateKeys(sec *secretfile.Dir, cfg model.Config) (*Keys, error) {
	k := &Keys{}
	// Profile signing key.
	if b, err := sec.Read(SigningKeyFile); err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("the profile signing key file is damaged")
		}
		k.Signing = ed25519.NewKeyFromSeed(seed)
	} else if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := sec.Write(SigningKeyFile, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n")); err != nil {
			return nil, err
		}
		k.Signing = priv
	} else {
		return nil, err
	}
	// Management TLS identity (self-signed; clients pin its SPKI).
	keyPEM, kerr := sec.Read(TLSKeyFile)
	certPEM, cerr := sec.Read(TLSCertFile)
	if kerr != nil || cerr != nil {
		var err error
		certPEM, keyPEM, err = newTLSIdentity(cfg)
		if err != nil {
			return nil, err
		}
		if err := sec.Write(TLSKeyFile, keyPEM); err != nil {
			return nil, err
		}
		if err := sec.Write(TLSCertFile, certPEM); err != nil {
			return nil, err
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("management TLS identity: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	k.TLS = cert
	k.TLSFingerprint = SPKIFingerprint(leaf)
	// Local administrator token (TEST only).
	if cfg.Authority.Mode == model.AuthorityLocal {
		if b, err := sec.Read(AdminTokenFile); err == nil {
			k.AdminToken = strings.TrimSpace(string(b))
		} else if errors.Is(err, os.ErrNotExist) {
			tok, err := randomToken()
			if err != nil {
				return nil, err
			}
			if err := sec.Write(AdminTokenFile, []byte(tok+"\n")); err != nil {
				return nil, err
			}
			k.AdminToken = tok
		} else {
			return nil, err
		}
	}
	return k, nil
}

// SPKIFingerprint is the lowercase hex SHA-256 of the certificate's SPKI.
func SPKIFingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(s[:])
}

func newTLSIdentity(cfg model.Config) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "HCG VPN management " + cfg.GatewayID, Organization: []string{"Hakmi Capital Group"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(3, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	if u, err := url.Parse(cfg.ManagementURL); err == nil {
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if u.Hostname() != "" {
			tpl.DNSNames = append(tpl.DNSNames, u.Hostname())
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "hcgvpn_admin_" + base64.RawURLEncoding.EncodeToString(b), nil
}

// Crockford base32 without I, L, O, U: unambiguous when read aloud.
var codeEnc = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewInvitationCode returns an 80-bit code formatted XXXX-XXXX-XXXX-XXXX.
func NewInvitationCode() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := codeEnc.EncodeToString(b) // 16 characters
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16], nil
}

// HashCode normalizes and hashes an invitation code.
func HashCode(code string) string {
	n := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	s := sha256.Sum256([]byte("hcg.vpn.invitation/1:" + n))
	return hex.EncodeToString(s[:])
}

// NewID returns a random identifier with a prefix.
func NewID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func base64URL(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
