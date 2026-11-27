// Package mgmt is the HCG VPN management API: enrollment of per-device
// public keys with single-use invitations, signed profiles, revocation,
// collaborator removal, gateway health and the audit log
// (docs/CONTRACTS.md). It serves TLS with a self-signed certificate that
// clients pin by SPKI fingerprint.
package mgmt

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/f1r3srp3nt/hcg-vpn/internal/contracts"
	"github.com/f1r3srp3nt/hcg-vpn/internal/gateway"
	"github.com/f1r3srp3nt/hcg-vpn/internal/identity"
	"github.com/f1r3srp3nt/hcg-vpn/internal/ipam"
	"github.com/f1r3srp3nt/hcg-vpn/internal/model"
	"github.com/f1r3srp3nt/hcg-vpn/internal/profile"
	"github.com/f1r3srp3nt/hcg-vpn/internal/store"
	"github.com/f1r3srp3nt/hcg-vpn/internal/uem"
	"github.com/f1r3srp3nt/hcg-vpn/internal/version"
	"github.com/f1r3srp3nt/hcg-vpn/internal/wgkey"
)

// Limits.
const (
	DefaultInvitationTTL = 15 * time.Minute
	MaxInvitationTTL     = 24 * time.Hour
	FailureWindow        = 10 * time.Minute
	MaxFailures          = 10
	PersistentKeepalive  = 25
)

// Server is the management API.
type Server struct {
	Config  model.Config
	Store   *store.Store
	Gateway *gateway.Gateway
	Auth    identity.Authorizer
	Trust   uem.DeviceTrust
	Keys    *Keys
	Logger  *log.Logger
	Now     func() time.Time

	mu       sync.Mutex
	failures map[string][]time.Time
}

type apiError struct {
	status int
	code   string
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func fail(status int, code, msg string) error { return &apiError{status, code, msg} }

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var ae *apiError
	var de *identity.Denied
	switch {
	case errors.As(err, &ae):
		writeJSON(w, ae.status, contracts.Error{Error: ae.msg, Code: ae.code, Protocol: version.Protocol})
	case errors.As(err, &de):
		writeJSON(w, de.Status, contracts.Error{Error: de.Msg, Code: de.Code, Protocol: version.Protocol})
	default:
		writeJSON(w, http.StatusInternalServerError, contracts.Error{Error: "internal error", Code: "internal", Protocol: version.Protocol})
	}
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "invalid_request", "the request body is not valid: "+err.Error())
	}
	return nil
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) audit(actor, action, ws, target, detail string) {
	_ = s.Store.Update(func(st *store.State) error {
		st.Audit = append(st.Audit, contracts.AuditEvent{At: s.now().UTC(), Actor: actor, Action: action, Workspace: ws, Target: target, Detail: detail})
		return nil
	})
}

// limited reports whether a client has failed too often recently.
func (s *Server) limited(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := s.now().Add(-FailureWindow)
	var keep []time.Time
	for _, t := range s.failures[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if s.failures == nil {
		s.failures = map[string][]time.Time{}
	}
	s.failures[ip] = keep
	return len(keep) >= MaxFailures
}

func (s *Server) recordFailure(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		s.failures = map[string][]time.Time{}
	}
	s.failures[ip] = append(s.failures[ip], s.now())
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, contracts.Health{Status: "ok", Product: version.ProductID, Version: version.Version, Protocol: version.Protocol})
	})
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	admin := func(pattern string, h func(w http.ResponseWriter, r *http.Request, p identity.Principal) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)
			if s.limited(ip) {
				writeErr(w, fail(http.StatusTooManyRequests, "rate_limited", "too many failed attempts; try again later"))
				return
			}
			p, err := s.Auth.Authenticate(r.Context(), bearer(r))
			if err != nil {
				s.recordFailure(ip)
				writeErr(w, err)
				return
			}
			if err := h(w, r, p); err != nil {
				writeErr(w, err)
			}
		})
	}
	admin("GET /v1/admin/whoami", s.whoami)
	admin("GET /v1/admin/workspaces", s.listWorkspaces)
	admin("GET /v1/admin/workspaces/{ws}/devices", s.listDevices)
	admin("POST /v1/admin/workspaces/{ws}/invitations", s.createInvitation)
	admin("POST /v1/admin/devices/{id}/revoke", s.revoke)
	admin("POST /v1/admin/workspaces/{ws}/members/{subject}/remove", s.removeMember)
	admin("GET /v1/admin/gateway/health", s.health)
	admin("GET /v1/admin/audit", s.auditLog)
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) workspace(id string) (model.WorkspaceConfig, error) {
	ws, ok := s.Config.Workspace(id)
	if !ok {
		return ws, fail(http.StatusNotFound, "not_found", "no such workspace")
	}
	return ws, nil
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	out := contracts.WhoAmI{Subject: p.Subject, Authority: p.Authority, Permissions: map[string][]string{}}
	for _, ws := range s.Config.Workspaces {
		for _, perm := range identity.Permissions {
			if s.Auth.Check(r.Context(), p, ws, perm) == nil {
				out.Permissions[ws.ID] = append(out.Permissions[ws.ID], perm)
			}
		}
	}
	writeJSON(w, 200, out)
	return nil
}

func (s *Server) counts() map[string][2]int {
	c := map[string][2]int{}
	s.Store.View(func(st *store.State) {
		for _, d := range st.Devices {
			v := c[d.Workspace]
			if d.Status == contracts.DeviceActive {
				v[0]++
			} else {
				v[1]++
			}
			c[d.Workspace] = v
		}
	})
	return c
}

func (s *Server) listWorkspaces(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	c := s.counts()
	out := []contracts.Workspace{}
	for _, ws := range s.Config.Workspaces {
		if s.Auth.Check(r.Context(), p, ws, identity.PermDevicesManage) != nil {
			continue
		}
		out = append(out, s.Config.PublicWorkspace(ws, c[ws.ID][0], c[ws.ID][1]))
	}
	writeJSON(w, 200, map[string]any{"workspaces": out})
	return nil
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	ws, err := s.workspace(r.PathValue("ws"))
	if err != nil {
		return err
	}
	if err := s.Auth.Check(r.Context(), p, ws, identity.PermDevicesManage); err != nil {
		return err
	}
	hs := s.Gateway.Handshakes()
	out := []contracts.Device{}
	s.Store.View(func(st *store.State) {
		for _, d := range st.Devices {
			if d.Workspace == ws.ID {
				if t, ok := hs[d.PublicKey]; ok && d.Status == contracts.DeviceActive {
					tt := t.UTC()
					d.LastHandshakeAt = &tt
				}
				out = append(out, d)
			}
		}
	})
	writeJSON(w, 200, map[string]any{"devices": out})
	return nil
}

func normSubject(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	ws, err := s.workspace(r.PathValue("ws"))
	if err != nil {
		return err
	}
	if err := s.Auth.Check(r.Context(), p, ws, identity.PermCollaboratorsInvite); err != nil {
		return err
	}
	var req contracts.InvitationCreateRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	subj := normSubject(req.Subject)
	if subj == "" || len(subj) > 200 || strings.ContainsAny(subj, " \t\r\n") {
		return fail(http.StatusBadRequest, "invalid_request", "subject (the invited person's HCG account or email) is required")
	}
	ttl := DefaultInvitationTTL
	if req.TTLMinutes > 0 {
		ttl = time.Duration(req.TTLMinutes) * time.Minute
	}
	if ttl > MaxInvitationTTL {
		return fail(http.StatusBadRequest, "invalid_request", "invitations last at most 24 hours")
	}
	code, err := NewInvitationCode()
	if err != nil {
		return err
	}
	now := s.now().UTC()
	inv := store.Invitation{ID: NewID("inv"), Workspace: ws.ID, Subject: subj, CodeHash: HashCode(code),
		CreatedBy: p.Subject, CreatedAt: now, ExpiresAt: now.Add(ttl).Truncate(time.Second)}
	if err := s.Store.Update(func(st *store.State) error {
		// A new invitation re-admits a previously removed collaborator.
		st.RemovedMembers = slices.DeleteFunc(st.RemovedMembers, func(m store.RemovedMember) bool {
			return m.Workspace == ws.ID && m.Subject == subj
		})
		st.Invitations = append(st.Invitations, inv)
		return nil
	}); err != nil {
		return err
	}
	str, err := profile.EncodeInvitation(contracts.Invitation{V: 1, API: s.Config.ManagementURL, Code: code,
		FP: s.Keys.TLSFingerprint, WS: ws.ID, WSName: ws.Name, Exp: inv.ExpiresAt})
	if err != nil {
		return err
	}
	s.audit(p.Subject, "invitation.created", ws.ID, inv.ID, "for "+subj+", expires "+inv.ExpiresAt.Format(time.RFC3339))
	writeJSON(w, 201, contracts.InvitationCreateResponse{ID: inv.ID, Invitation: str, ExpiresAt: inv.ExpiresAt})
	return nil
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.limited(ip) {
		writeErr(w, fail(http.StatusTooManyRequests, "rate_limited", "too many failed attempts; try again later"))
		return
	}
	resp, ws, subj, err := s.doEnroll(r)
	if err != nil {
		s.recordFailure(ip)
		code := "error"
		var ae *apiError
		var de *identity.Denied
		if errors.As(err, &ae) {
			code = ae.code
		} else if errors.As(err, &de) {
			code = de.Code
		}
		s.audit(orDefault(subj, "unknown"), "device.enroll_refused", ws, "", code)
		writeErr(w, err)
		return
	}
	s.audit(subj, "device.enrolled", ws, resp.Device.ID, resp.Device.Platform+" "+resp.Device.Address+" key "+resp.Device.PublicKey)
	writeJSON(w, http.StatusCreated, resp)
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (s *Server) doEnroll(r *http.Request) (resp contracts.EnrollResponse, wsID, subject string, err error) {
	var req contracts.EnrollRequest
	if err = decode(r, &req); err != nil {
		return
	}
	pub, perr := wgkey.ParsePublic(req.PublicKey)
	if perr != nil {
		err = fail(http.StatusBadRequest, "invalid_request", "publicKey: "+perr.Error())
		return
	}
	if !slices.Contains(contracts.Platforms, req.Platform) {
		err = fail(http.StatusBadRequest, "invalid_request", "platform must be one of "+strings.Join(contracts.Platforms, ", "))
		return
	}
	name := strings.TrimSpace(req.DeviceName)
	if name == "" || len(name) > 80 {
		err = fail(http.StatusBadRequest, "invalid_request", "deviceName is required (at most 80 characters)")
		return
	}
	now := s.now().UTC()
	hash := HashCode(req.Code)

	// Find the invitation (constant-time comparison of hashes).
	var inv store.Invitation
	found := false
	s.Store.View(func(st *store.State) {
		for _, i := range st.Invitations {
			if subtle.ConstantTimeCompare([]byte(i.CodeHash), []byte(hash)) == 1 {
				inv, found = i, true
			}
		}
	})
	if !found {
		err = fail(http.StatusForbidden, "invitation_invalid", "the invitation code is not valid")
		return
	}
	wsID, subject = inv.Workspace, inv.Subject
	switch {
	case inv.UsedAt != nil:
		err = fail(http.StatusForbidden, "invitation_used", "this invitation has already been used")
		return
	case !now.Before(inv.ExpiresAt):
		err = fail(http.StatusForbidden, "invitation_expired", "this invitation has expired")
		return
	}
	ws, werr := s.workspace(inv.Workspace)
	if werr != nil {
		err = werr
		return
	}
	// Central identity: the signed-in person must be the invited person and
	// hold vpn.connect in the workspace's organisation.
	if s.Auth.EnrollmentNeedsToken() {
		p, aerr := s.Auth.Authenticate(r.Context(), bearer(r))
		if aerr != nil {
			err = aerr
			return
		}
		if p.Subject != inv.Subject && normSubject(p.Email) != inv.Subject {
			err = fail(http.StatusForbidden, "subject_mismatch", "this invitation was issued to a different HCG account")
			return
		}
		if cerr := s.Auth.Check(r.Context(), p, ws, identity.PermConnect); cerr != nil {
			err = cerr
			return
		}
	}
	// Device trust (HCG UEM) when the workspace requires it.
	if ws.RequireDeviceTrust {
		v, terr := s.Trust.Evaluate(r.Context(), req.UEM, req.Platform)
		if terr != nil || !v.Trusted {
			err = fail(http.StatusForbidden, "device_untrusted", "this workspace requires an HCG UEM trusted device: "+v.Detail)
			return
		}
	}
	gwPub, ok := s.Gateway.PublicKey(ws.ID)
	if !ok {
		err = fail(http.StatusServiceUnavailable, "internal", "the workspace interface is not running")
		return
	}

	var dev store.Device
	err = s.Store.Update(func(st *store.State) error {
		// Re-check under the lock: single use.
		idx := slices.IndexFunc(st.Invitations, func(i store.Invitation) bool { return i.ID == inv.ID })
		if idx < 0 || st.Invitations[idx].UsedAt != nil {
			return fail(http.StatusForbidden, "invitation_used", "this invitation has already been used")
		}
		for _, m := range st.RemovedMembers {
			if m.Workspace == ws.ID && m.Subject == inv.Subject && m.At.After(inv.CreatedAt) {
				return fail(http.StatusForbidden, "invitation_invalid", "this collaborator was removed from the workspace after the invitation was issued")
			}
		}
		inUse, retired := map[netip.Addr]bool{}, map[netip.Addr]bool{}
		active := 0
		for _, d := range st.Devices {
			if d.PublicKey == pub.String() {
				if d.Status == contracts.DeviceRevoked {
					return fail(http.StatusConflict, "device_revoked", "this device key was revoked; generate a new key and use a new invitation")
				}
				return fail(http.StatusConflict, "invalid_request", "this device key is already enrolled")
			}
			if d.Workspace != ws.ID {
				continue
			}
			a, _ := netip.ParseAddr(d.Address)
			if d.Status == contracts.DeviceActive {
				inUse[a] = true
				active++
			} else {
				retired[a] = true
			}
		}
		if active >= ws.MaxDevices {
			return fail(http.StatusConflict, "workspace_full", "the workspace has reached its device limit")
		}
		addr, aerr := ipam.Allocate(ws.Prefix(), inUse, retired)
		if aerr != nil {
			return fail(http.StatusConflict, "workspace_full", aerr.Error())
		}
		dev = store.Device{ID: NewID("dev"), Workspace: ws.ID, Subject: inv.Subject, Name: name, Platform: req.Platform,
			PublicKey: pub.String(), Address: addr.String(), Status: contracts.DeviceActive, CreatedAt: now}
		st.Devices = append(st.Devices, dev)
		st.Invitations[idx].UsedAt = &now
		st.Invitations[idx].UsedBy = dev.ID
		return nil
	})
	if err != nil {
		return
	}
	if rerr := s.Gateway.Reconcile("enroll " + dev.ID); rerr != nil {
		s.Logger.Printf("reconcile after enrollment: %v", rerr)
	}
	sp, serr := profile.Sign(s.Profile(ws, dev, gwPub), s.Keys.Signing)
	if serr != nil {
		err = serr
		return
	}
	resp = contracts.EnrollResponse{Device: dev, SigningKey: profile.EncodeSigningKey(s.Keys.Signing.Public().(ed25519.PublicKey)), Profile: sp}
	return
}

// Profile builds the profile of a device.
func (s *Server) Profile(ws model.WorkspaceConfig, d store.Device, gwPub wgkey.PublicKey) contracts.Profile {
	gw := ws.GatewayAddr()
	routes := []string{netip.PrefixFrom(gw, 32).String()}
	var mail []string
	seen := map[string]bool{routes[0]: true}
	addRoute := func(c string) {
		if !seen[c] {
			seen[c] = true
			routes = append(routes, c)
		}
	}
	if ws.AllowPeerToPeer {
		addRoute(ws.Prefix().String())
	}
	for _, r := range s.Config.ResourcesOf(ws) {
		c := netip.MustParsePrefix(r.CIDR).Masked().String()
		addRoute(c)
		if r.Purpose == "mail" {
			mail = append(mail, c)
		}
	}
	sort.Strings(routes[1:])
	return contracts.Profile{
		Format: contracts.FormatProfile, Product: version.ProductID, ProfileID: NewID("prf"), IssuedAt: s.now().UTC().Truncate(time.Second),
		Workspace: contracts.Ref{ID: ws.ID, Name: ws.Name},
		Device:    contracts.ProfileDevice{ID: d.ID, Name: d.Name, PublicKey: d.PublicKey},
		Interface: contracts.ProfileInterface{Addresses: []string{d.Address + "/32"}, MTU: s.Config.WireGuard.MTU},
		DNS:       contracts.DNS{Servers: []string{gw.String()}, MatchDomains: []string{ws.DNSDomain}},
		Gateway: contracts.ProfileGateway{ID: s.Config.GatewayID, PublicKey: gwPub.String(),
			Endpoint: net.JoinHostPort(s.Config.PublicEndpoint, strconv.Itoa(ws.ListenPort)), PersistentKeepalive: PersistentKeepalive},
		Routes:     contracts.Routes{Mode: "split", AllowedIPs: routes},
		MailRoute:  contracts.MailRoute{AllowedIPs: nonNil(mail)},
		Management: contracts.Management{API: s.Config.ManagementURL, TLSFingerprint: s.Keys.TLSFingerprint},
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	id := r.PathValue("id")
	var body struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &body); err != nil {
			return err
		}
	}
	var dev store.Device
	s.Store.View(func(st *store.State) {
		for _, d := range st.Devices {
			if d.ID == id {
				dev = d
			}
		}
	})
	if dev.ID == "" {
		return fail(http.StatusNotFound, "not_found", "no such device")
	}
	ws, err := s.workspace(dev.Workspace)
	if err != nil {
		return err
	}
	if err := s.Auth.Check(r.Context(), p, ws, identity.PermDevicesManage); err != nil {
		return err
	}
	updated, err := s.revokeDevices(func(d store.Device) bool { return d.ID == id }, orDefault(strings.TrimSpace(body.Reason), "revoked by administrator"))
	if err != nil {
		return err
	}
	if len(updated) == 1 {
		dev = updated[0]
		s.audit(p.Subject, "device.revoked", ws.ID, id, dev.RevokedReason)
	}
	writeJSON(w, 200, map[string]any{"device": dev})
	return nil
}

// revokeDevices marks matching active devices revoked, persists, and
// reconciles immediately so the peer is removed from WireGuard and its
// address is dropped by the firewall.
func (s *Server) revokeDevices(match func(store.Device) bool, reason string) ([]store.Device, error) {
	now := s.now().UTC()
	var out []store.Device
	if err := s.Store.Update(func(st *store.State) error {
		for i := range st.Devices {
			d := &st.Devices[i]
			if d.Status == contracts.DeviceActive && match(*d) {
				d.Status = contracts.DeviceRevoked
				d.RevokedAt = &now
				d.RevokedReason = reason
				out = append(out, *d)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(out) > 0 {
		if err := s.Gateway.Reconcile(fmt.Sprintf("revoke %d device(s)", len(out))); err != nil {
			return out, fail(http.StatusInternalServerError, "internal", "the devices are revoked in the registry, but the gateway could not apply it: "+err.Error())
		}
	}
	return out, nil
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	ws, err := s.workspace(r.PathValue("ws"))
	if err != nil {
		return err
	}
	if err := s.Auth.Check(r.Context(), p, ws, identity.PermCollaboratorsInvite); err != nil {
		return err
	}
	subj := normSubject(r.PathValue("subject"))
	if subj == "" {
		return fail(http.StatusBadRequest, "invalid_request", "subject is required")
	}
	now := s.now().UTC()
	if err := s.Store.Update(func(st *store.State) error {
		st.RemovedMembers = append(st.RemovedMembers, store.RemovedMember{Workspace: ws.ID, Subject: subj, At: now, By: p.Subject})
		// Pending invitations for the person stop working too.
		for i := range st.Invitations {
			in := &st.Invitations[i]
			if in.Workspace == ws.ID && in.Subject == subj && in.UsedAt == nil && in.ExpiresAt.After(now) {
				in.ExpiresAt = now
			}
		}
		return nil
	}); err != nil {
		return err
	}
	revoked, err := s.revokeDevices(func(d store.Device) bool { return d.Workspace == ws.ID && d.Subject == subj }, "collaborator removed from workspace")
	if err != nil {
		return err
	}
	ids := []string{}
	for _, d := range revoked {
		ids = append(ids, d.ID)
	}
	s.audit(p.Subject, "member.removed", ws.ID, subj, fmt.Sprintf("%d device(s) revoked", len(ids)))
	writeJSON(w, 200, map[string]any{"revokedDevices": ids})
	return nil
}

func (s *Server) adminAny(ctx context.Context, p identity.Principal) error {
	var last error = fail(http.StatusForbidden, "forbidden", "no workspace grants gateway administration")
	for _, ws := range s.Config.Workspaces {
		if err := s.Auth.Check(ctx, p, ws, identity.PermGatewaysAdmin); err == nil {
			return nil
		} else {
			last = err
		}
	}
	return last
}

func (s *Server) health(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.adminAny(r.Context(), p); err != nil {
		return err
	}
	writeJSON(w, 200, s.Gateway.Health(r.Context()))
	return nil
}

func (s *Server) auditLog(w http.ResponseWriter, r *http.Request, p identity.Principal) error {
	if err := s.adminAny(r.Context(), p); err != nil {
		return err
	}
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 1000 {
		limit = v
	}
	var ev []contracts.AuditEvent
	s.Store.View(func(st *store.State) {
		ev = st.Audit
		if len(ev) > limit {
			ev = ev[len(ev)-limit:]
		}
	})
	if ev == nil {
		ev = []contracts.AuditEvent{}
	}
	writeJSON(w, 200, map[string]any{"events": ev})
	return nil
}

// TLSConfig returns the server TLS configuration (TLS 1.3 only).
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.Keys.TLS}}
}

// Serve runs the API on addr until ctx ends.
func (s *Server) Serve(ctx context.Context, addr string) error {
	ln, err := tls.Listen("tcp", addr, s.TLSConfig())
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, ErrorLog: s.Logger}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
