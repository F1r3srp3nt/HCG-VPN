//go:build !linux && !darwin

package wg

import "errors"

// Userspace is not available on this platform yet (Windows is Phase 2).
type Userspace struct{ UAPI bool }

// Name implements Backend.
func (Userspace) Name() string { return "userspace" }

// Open implements Backend.
func (Userspace) Open(string, int) (Device, error) {
	return nil, errors.New("the userspace WireGuard backend is not available on this platform yet")
}
