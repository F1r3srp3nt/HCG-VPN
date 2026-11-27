// Package wgkey implements WireGuard (Curve25519) keys. It uses the audited
// X25519 implementation from golang.org/x/crypto; no cryptography is
// invented here.
package wgkey

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// KeyLen is the length of a WireGuard key.
const KeyLen = 32

// PublicKey is a WireGuard public key.
type PublicKey [KeyLen]byte

// PrivateKey is a WireGuard private key. Its String method never reveals it.
type PrivateKey [KeyLen]byte

// Generate returns a new, clamped private key from the system CSPRNG
// (identical to `wg genkey`).
func Generate() (PrivateKey, error) {
	var k PrivateKey
	if _, err := rand.Read(k[:]); err != nil {
		return k, fmt.Errorf("generate key: %w", err)
	}
	k.clamp()
	return k, nil
}

func (k *PrivateKey) clamp() {
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
}

// Public derives the public key (identical to `wg pubkey`).
func (k PrivateKey) Public() PublicKey {
	var p PublicKey
	out, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil { // only for low-order points, impossible from the base point
		panic(err)
	}
	copy(p[:], out)
	return p
}

// IsZero reports an unset key.
func (k PrivateKey) IsZero() bool {
	var z PrivateKey
	return subtle.ConstantTimeCompare(k[:], z[:]) == 1
}

// String hides the key so it cannot end up in logs by accident.
func (k PrivateKey) String() string { return "(private key hidden)" }

// GoString hides the key in %#v as well.
func (k PrivateKey) GoString() string { return k.String() }

// MarshalText refuses to serialize private keys implicitly.
func (k PrivateKey) MarshalText() ([]byte, error) {
	return nil, errors.New("wgkey: private keys are never serialized implicitly; use Base64() explicitly")
}

// Base64 returns the key in wg format. Call only where the key must leave
// memory on purpose (secure storage, the local helper socket).
func (k PrivateKey) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Hex returns the key in WireGuard UAPI format.
func (k PrivateKey) Hex() string { return hex.EncodeToString(k[:]) }

// String returns the public key in wg (base64) format.
func (p PublicKey) String() string { return base64.StdEncoding.EncodeToString(p[:]) }

// Hex returns the public key in UAPI format.
func (p PublicKey) Hex() string { return hex.EncodeToString(p[:]) }

// MarshalText encodes the public key as base64.
func (p PublicKey) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText parses a base64 public key.
func (p *PublicKey) UnmarshalText(b []byte) error {
	k, err := ParsePublic(string(b))
	if err != nil {
		return err
	}
	*p = k
	return nil
}

// IsZero reports an unset key.
func (p PublicKey) IsZero() bool { return p == PublicKey{} }

func decode(s string) ([KeyLen]byte, error) {
	var k [KeyLen]byte
	if len(s) != 44 {
		return k, errors.New("a WireGuard key is 44 base64 characters")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != KeyLen {
		return k, errors.New("not a valid WireGuard key")
	}
	copy(k[:], b)
	return k, nil
}

// ParsePublic parses a base64 public key and rejects the all-zero key.
func ParsePublic(s string) (PublicKey, error) {
	k, err := decode(s)
	if err != nil {
		return PublicKey{}, err
	}
	if k == ([KeyLen]byte{}) {
		return PublicKey{}, errors.New("the all-zero key is not a valid public key")
	}
	return PublicKey(k), nil
}

// ParsePrivate parses a base64 private key (clamping it like wg does).
func ParsePrivate(s string) (PrivateKey, error) {
	k, err := decode(s)
	if err != nil {
		return PrivateKey{}, err
	}
	pk := PrivateKey(k)
	if pk.IsZero() {
		return PrivateKey{}, errors.New("the all-zero key is not a valid private key")
	}
	pk.clamp()
	return pk, nil
}
