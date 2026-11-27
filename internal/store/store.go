// Package store persists gateway state (devices, invitations, removed
// members, audit events) as one JSON file written atomically with mode 0600.
// It holds no private keys: devices are known only by their public keys, and
// invitations only by the SHA-256 of their code.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
)

// StateVersion is the current state file version.
const StateVersion = 1

// MaxAudit is the number of audit events kept.
const MaxAudit = 2000

// Device is a stored device.
type Device = contracts.Device

// Invitation is a stored invitation (the code itself is never stored).
type Invitation struct {
	ID        string     `json:"id"`
	Workspace string     `json:"workspace"`
	Subject   string     `json:"subject"`
	CodeHash  string     `json:"codeHash"`
	CreatedBy string     `json:"createdBy"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	UsedBy    string     `json:"usedBy,omitempty"`
}

// RemovedMember records a collaborator removed from a workspace. A removed
// subject cannot enroll again with an older invitation.
type RemovedMember struct {
	Workspace string    `json:"workspace"`
	Subject   string    `json:"subject"`
	At        time.Time `json:"at"`
	By        string    `json:"by"`
}

// State is the persisted gateway state.
type State struct {
	Version        int                    `json:"version"`
	Devices        []Device               `json:"devices"`
	Invitations    []Invitation           `json:"invitations"`
	RemovedMembers []RemovedMember        `json:"removedMembers"`
	Audit          []contracts.AuditEvent `json:"audit"`
}

// Store is a file-backed state store.
type Store struct {
	mu   sync.Mutex
	path string
	st   State
}

// Open loads (or initializes) the state file.
func Open(path string) (*Store, error) {
	s := &Store{path: path, st: State{Version: StateVersion}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		return s, s.saveLocked()
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, &s.st); err != nil {
		return nil, err
	}
	if s.st.Version != StateVersion {
		return nil, errors.New("unsupported state version")
	}
	return s, nil
}

// View runs f with a read-only copy of the state.
func (s *Store) View(f func(st *State)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.copyLocked()
	f(&cp)
}

// Update runs f on the state and persists it if f returns nil. A failed save
// rolls the change back.
func (s *Store) Update(f func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.copyLocked()
	if err := f(&s.st); err != nil {
		s.st = before
		return err
	}
	if len(s.st.Audit) > MaxAudit {
		s.st.Audit = s.st.Audit[len(s.st.Audit)-MaxAudit:]
	}
	if err := s.saveLocked(); err != nil {
		s.st = before
		return err
	}
	return nil
}

func (s *Store) copyLocked() State {
	b, _ := json.Marshal(s.st)
	var cp State
	_ = json.Unmarshal(b, &cp)
	return cp
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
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
	return os.Rename(tmp.Name(), s.path)
}
