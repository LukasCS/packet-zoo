package dns

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Server answers questions from its own zones and, if it has a Resolver and the client
// asks for recursion, for every other name too.
type Server struct {
	Zones    []*Zone
	Resolver *Resolver // nil: authoritative only

	Answered atomic.Int64

	mu    sync.Mutex
	udp   []net.PacketConn
	tcp   []net.Listener
	close bool
}

// Handle turns one query (wire bytes) into the answer (wire bytes). maxUDP is the
// largest answer allowed, or 0 for TCP. It returns nil when nothing should be sent.
func (s *Server) Handle(query []byte, maxUDP int) []byte {
	q, err := Unpack(query)
	if err != nil {
		if len(query) >= 12 {
			// We know the ID, so tell the client it sent garbage.
			resp := &Message{Header: Header{ID: binary.BigEndian.Uint16(query), QR: true, Rcode: RcodeFormErr}}
			b, _ := resp.Pack()
			return b
		}
		return nil
	}
	if q.QR {
		return nil // never answer an answer
	}
	resp := s.Answer(q)
	if opt, ok := q.OPT(); ok && maxUDP > 0 {
		if sz := int(opt.Class); sz > maxUDP {
			maxUDP = min(sz, 1232)
		}
		resp.Additional = append(resp.Additional, NewOPT(1232))
	}
	b, err := resp.Pack()
	if err != nil {
		resp = &Message{Header: Header{ID: q.ID, QR: true, RD: q.RD, Rcode: RcodeServFail}, Questions: q.Questions}
		b, _ = resp.Pack()
		return b
	}
	if maxUDP > 0 && len(b) > maxUDP {
		// Too big for UDP: send the header and question with TC set, the client retries over TCP.
		t := &Message{Header: resp.Header, Questions: resp.Questions}
		t.TC = true
		b, _ = t.Pack()
	}
	s.Answered.Add(1)
	return b
}

// Answer builds the reply message for a parsed query.
func (s *Server) Answer(q *Message) *Message {
	resp := &Message{Header: Header{ID: q.ID, QR: true, Opcode: q.Opcode, RD: q.RD, RA: s.Resolver != nil}, Questions: q.Questions}
	if q.Opcode != 0 {
		resp.Rcode = RcodeNotImp
		return resp
	}
	if len(q.Questions) != 1 {
		resp.Rcode = RcodeFormErr
		return resp
	}
	qq := q.Questions[0]
	qq.Name = CanonicalName(qq.Name)
	if qq.Class != ClassIN && qq.Class != 255 {
		resp.Rcode = RcodeRefused
		return resp
	}
	if z := s.zoneFor(qq.Name); z != nil {
		resp.Rcode, resp.AA, resp.Answers, resp.Authority, resp.Additional = z.Answer(qq)
		return resp
	}
	if s.Resolver != nil && q.RD {
		res, err := s.Resolver.Resolve(qq)
		if err != nil {
			resp.Rcode = RcodeServFail
			return resp
		}
		resp.Rcode, resp.Answers, resp.Authority = res.Rcode, res.Answers, res.Authority
		return resp
	}
	resp.Rcode = RcodeRefused
	return resp
}

func (s *Server) zoneFor(name string) *Zone {
	var best *Zone
	for _, z := range s.Zones {
		if IsSubdomain(name, z.Origin) && (best == nil || len(z.Origin) > len(best.Origin)) {
			best = z
		}
	}
	return best
}

// ListenAndServe answers on UDP and TCP at addr until Close is called.
func (s *Server) ListenAndServe(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	s.mu.Lock()
	s.udp = append(s.udp, pc)
	s.tcp = append(s.tcp, ln)
	s.mu.Unlock()
	go s.serveTCP(ln)
	return s.serveUDP(pc)
}

// Start is ListenAndServe in the background; it returns once the sockets are open.
func (s *Server) Start(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		pc.Close()
		return err
	}
	s.mu.Lock()
	s.udp = append(s.udp, pc)
	s.tcp = append(s.tcp, ln)
	s.mu.Unlock()
	go s.serveTCP(ln)
	go s.serveUDP(pc)
	return nil
}

// Close stops every listener.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.close = true
	for _, c := range s.udp {
		c.Close()
	}
	for _, l := range s.tcp {
		l.Close()
	}
}

func (s *Server) serveUDP(pc net.PacketConn) error {
	for {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			if out := s.Handle(buf[:n], 512); out != nil {
				pc.WriteTo(out, from)
			}
		}()
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var l [2]byte
				if _, err := readFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := readFull(c, q); err != nil {
					return
				}
				out := s.Handle(q, 0)
				if out == nil {
					return
				}
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}
		}()
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
