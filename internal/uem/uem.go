// Package uem is the device-trust adapter boundary for HCG UEM (device
// enrollment and trust). HCG UEM has no published API yet (its repository
// holds only a README), so no endpoint is invented here:
//
//   - not-configured: no device is trusted; workspaces that require device
//     trust refuse every enrollment (fail closed).
//   - static: a TEST-only allowlist of UEM device IDs.
//   - hcg-uem: reserved for the real integration; it refuses until HCG UEM
//     publishes a verifiable attestation contract.
package uem

import (
	"context"
	"errors"
	"slices"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
)

// Verdict is the result of a trust evaluation.
type Verdict struct {
	Trusted bool
	Detail  string
}

// DeviceTrust evaluates UEM evidence presented at enrollment.
type DeviceTrust interface {
	Mode() string
	Evaluate(ctx context.Context, ev *contracts.UEMEvidence, platform string) (Verdict, error)
}

// New returns the adapter configured in gateway.json.
func New(c model.UEMConfig) (DeviceTrust, error) {
	switch c.Mode {
	case "", "not-configured":
		return NotConfigured{}, nil
	case "static":
		return Static{IDs: c.TrustedDeviceIDs}, nil
	case "hcg-uem":
		return Pending{}, nil
	}
	return nil, errors.New("unknown uem.mode")
}

// NotConfigured trusts nothing.
type NotConfigured struct{}

// Mode implements DeviceTrust.
func (NotConfigured) Mode() string { return "not-configured" }

// Evaluate implements DeviceTrust.
func (NotConfigured) Evaluate(context.Context, *contracts.UEMEvidence, string) (Verdict, error) {
	return Verdict{Trusted: false, Detail: "HCG UEM is not configured on this gateway"}, nil
}

// Static trusts a fixed list of UEM device IDs (TEST environment).
type Static struct{ IDs []string }

// Mode implements DeviceTrust.
func (Static) Mode() string { return "static" }

// Evaluate implements DeviceTrust.
func (s Static) Evaluate(_ context.Context, ev *contracts.UEMEvidence, _ string) (Verdict, error) {
	if ev == nil || ev.DeviceID == "" {
		return Verdict{Detail: "no HCG UEM device ID was presented"}, nil
	}
	if slices.Contains(s.IDs, ev.DeviceID) {
		return Verdict{Trusted: true, Detail: "device is on the TEST trust list"}, nil
	}
	return Verdict{Detail: "device is not enrolled in HCG UEM"}, nil
}

// Pending is the placeholder for the HCG UEM API.
type Pending struct{}

// Mode implements DeviceTrust.
func (Pending) Mode() string { return "hcg-uem" }

// Evaluate implements DeviceTrust.
func (Pending) Evaluate(context.Context, *contracts.UEMEvidence, string) (Verdict, error) {
	return Verdict{Detail: "the HCG UEM trust API is not available yet; enrollment that requires device trust is refused"}, nil
}
