// Package dnsserver answers private names for one workspace. It is
// authoritative for the workspace domain only and never recurses or
// forwards: names outside the domain are REFUSED, so the gateway does not
// become a resolver for (or observer of) devices' general DNS traffic.
// Clients send only the workspace's match domains here (split DNS).
//
// Each workspace has its own server bound to its own gateway address, so a
// device in one workspace can never learn another workspace's names.
// Queries are not logged.
package dnsserver

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/dns/dnsmessage"
)

// Zone is the data of one workspace.
type Zone struct {
	Domain  string                // e.g. "int.hcg-vpn.internal"
	Records map[string]netip.Addr // fully-qualified lower-case name (no trailing dot) -> address
}

// NewZone builds a zone from relative names. "gateway" always resolves to
// the gateway address.
func NewZone(domain string, gateway netip.Addr, rel map[string]netip.Addr) Zone {
	z := Zone{Domain: strings.ToLower(strings.TrimSuffix(domain, ".")), Records: map[string]netip.Addr{}}
	z.Records["gateway."+z.Domain] = gateway
	for n, a := range rel {
		z.Records[strings.ToLower(n)+"."+z.Domain] = a
	}
	return z
}

func (z Zone) inZone(name string) bool {
	return name == z.Domain || strings.HasSuffix(name, "."+z.Domain)
}

// Answer builds the response to one query packet.
func (z Zone) Answer(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	if h.Response {
		return nil, errors.New("not a query")
	}
	q, err := p.Question()
	resp := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired}}
	if err != nil || h.OpCode != 0 {
		resp.Header.RCode = dnsmessage.RCodeFormatError
		if h.OpCode != 0 {
			resp.Header.RCode = dnsmessage.RCodeNotImplemented
		}
		return resp.Pack()
	}
	resp.Questions = []dnsmessage.Question{q}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	switch {
	case q.Class != dnsmessage.ClassINET:
		resp.Header.RCode = dnsmessage.RCodeRefused
	case !z.inZone(name):
		resp.Header.Authoritative = false
		resp.Header.RCode = dnsmessage.RCodeRefused
	default:
		addr, ok := z.Records[name]
		switch {
		case !ok && name != z.Domain:
			resp.Header.RCode = dnsmessage.RCodeNameError
		case ok && q.Type == dnsmessage.TypeA && addr.Is4():
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: addr.As4()},
			}}
		default: // the name exists but has no record of this type (NODATA)
		}
	}
	return resp.Pack()
}

// Server serves one zone on one UDP address.
type Server struct {
	zone    atomic.Value // Zone
	conn    net.PacketConn
	wg      sync.WaitGroup
	running atomic.Bool
}

// Listen starts a server on addr (e.g. 10.60.0.1:53).
func Listen(addr string, z Zone) (*Server, error) {
	c, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{conn: c}
	s.zone.Store(z)
	s.running.Store(true)
	s.wg.Add(1)
	go s.loop()
	return s, nil
}

// SetZone replaces the zone data.
func (s *Server) SetZone(z Zone) { s.zone.Store(z) }

// Running reports whether the server is serving.
func (s *Server) Running() bool { return s.running.Load() }

func (s *Server) loop() {
	defer s.wg.Done()
	defer s.running.Store(false)
	buf := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		z := s.zone.Load().(Zone)
		out, err := z.Answer(buf[:n])
		if err != nil {
			continue
		}
		_, _ = s.conn.WriteTo(out, from)
	}
}

// Close stops the server.
func (s *Server) Close() error {
	err := s.conn.Close()
	s.wg.Wait()
	return err
}

// Query sends one A query to server and returns the address (for
// diagnostics and tests). rcode is returned for non-success answers.
func Query(conn net.Conn, name string) (netip.Addr, dnsmessage.RCode, error) {
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return netip.Addr{}, 0, err
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x4843, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	q, err := m.Pack()
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if _, err := conn.Write(q); err != nil {
		return netip.Addr{}, 0, err
	}
	buf := make([]byte, 1500)
	k, err := conn.Read(buf)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	var r dnsmessage.Message
	if err := r.Unpack(buf[:k]); err != nil {
		return netip.Addr{}, 0, err
	}
	if r.Header.ID != 0x4843 {
		return netip.Addr{}, 0, errors.New("mismatched DNS answer")
	}
	if r.Header.RCode != dnsmessage.RCodeSuccess {
		return netip.Addr{}, r.Header.RCode, nil
	}
	for _, a := range r.Answers {
		if ar, ok := a.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(ar.A), r.Header.RCode, nil
		}
	}
	return netip.Addr{}, r.Header.RCode, nil
}
