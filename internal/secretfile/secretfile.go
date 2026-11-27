// Package secretfile stores gateway secrets (WireGuard keys, the profile
// signing key, the management TLS key, the TEST administrator token) in a
// root-owned directory with 0700/0600 permissions, the same protection
// wg-quick uses for /etc/wireguard. Files with looser permissions are
// refused, the way OpenSSH refuses world-readable keys.
//
// Desktop clients do not use this package for their keys: the macOS app keeps
// device keys in the Keychain.
package secretfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Dir is a protected secrets directory.
type Dir struct{ path string }

// Open creates (0700) or checks the directory.
func Open(path string) (*Dir, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is accessible by other users (%v); run: chmod 700 %s", path, st.Mode().Perm(), path)
	}
	return &Dir{path: path}, nil
}

// Path returns the directory.
func (d *Dir) Path() string { return d.path }

func (d *Dir) file(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return "", errors.New("invalid secret name")
	}
	return filepath.Join(d.path, name), nil
}

// Read returns a secret, or os.ErrNotExist.
func (d *Dir) Read(name string) ([]byte, error) {
	p, err := d.file(name)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is accessible by other users (%v); refusing to use it", p, st.Mode().Perm())
	}
	return os.ReadFile(p)
}

// Write stores a secret atomically with mode 0600.
func (d *Dir) Write(name string, data []byte) error {
	p, err := d.file(name)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.path, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Exists reports whether a secret is present.
func (d *Dir) Exists(name string) bool {
	p, err := d.file(name)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Delete removes a secret.
func (d *Dir) Delete(name string) error {
	p, err := d.file(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
