// Package hcgserver connects HCG VPN to HCG Server
// (github.com/F1r3srp3nt/HCG-Server) without changing it.
//
// HCG Server's device API (default :7610) speaks TLS 1.3 with a self-signed
// certificate whose public key is the server's identity; trust is a pinned
// SHA-256 fingerprint of the DER SubjectPublicKeyInfo, which `hcg-agent run`
// prints at start. Probe dials the device API (through the VPN when run on a
// client, directly when run on the gateway), verifies that pin, and confirms
// the HCG Device Link protocol answers (an unauthenticated request is
// refused with an error body that names "hcg.devicelink/1"). It never
// authenticates, pairs, or sends credentials: pairing with HCG Server stays
// an explicit HCG Server step.
package hcgserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// DeviceLinkProtocol is HCG Server's Device Link protocol label.
const DeviceLinkProtocol = "hcg.devicelink/1"

// Result is the outcome of a probe, in HCG Server's vocabulary:
// configured → reachable → verified working.
type Result struct {
	Configured       bool   `json:"configured"`
	Reachable        bool   `json:"reachable"`
	IdentityVerified bool   `json:"identityVerified"`
	DeviceLink       bool   `json:"deviceLink"`
	ObservedKey      string `json:"observedFingerprint,omitempty"`
	Detail           string `json:"detail"`
}

// NormalizeFingerprint accepts "ABCD EF01 …" (as hcg-agent prints it) or hex.
func NormalizeFingerprint(fp string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp), " ", ""))
}

// SPKIFingerprint is the HCG Server fingerprint of a certificate.
func SPKIFingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(s[:])
}

// Probe checks an HCG Server device API at addr (host:port).
func Probe(ctx context.Context, addr, fingerprint string) Result {
	want := NormalizeFingerprint(fingerprint)
	r := Result{Configured: addr != "" && len(want) == 64}
	if !r.Configured {
		r.Detail = "HCG Server address and fingerprint are not configured"
		return r
	}
	var observed string
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // replaced by the pin check below; never used without it
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			observed = SPKIFingerprint(c)
			if subtle.ConstantTimeCompare([]byte(observed), []byte(want)) != 1 {
				return fmt.Errorf("HCG Server identity mismatch: expected %s, got %s", want, observed)
			}
			return nil
		},
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		r.Detail = "HCG Server is not reachable: " + err.Error()
		return r
	}
	r.Reachable = true
	conn := tls.Client(raw, cfg)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		r.ObservedKey = observed
		r.Detail = "TLS identity check failed: " + err.Error()
		return r
	}
	r.IdentityVerified = true
	r.ObservedKey = observed
	// One unauthenticated Device Link request on the verified connection.
	tr := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://hcg-server/peer/v1/link/host", nil)
	resp, err := hc.Do(req)
	if err != nil {
		r.Detail = "identity verified, but the Device Link API did not answer: " + err.Error()
		return r
	}
	defer resp.Body.Close()
	var body struct {
		Protocol string `json:"protocol"`
		Code     string `json:"code"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
	if body.Protocol == DeviceLinkProtocol {
		r.DeviceLink = true
		r.Detail = fmt.Sprintf("verified working: identity pinned, Device Link answered (HTTP %d %s without credentials, as expected)", resp.StatusCode, body.Code)
	} else {
		r.Detail = fmt.Sprintf("identity verified, but the answer (HTTP %d) does not identify HCG Device Link", resp.StatusCode)
	}
	return r
}
