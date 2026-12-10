// Package dns reads and writes DNS messages (RFC 1035) without any outside library.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Record types this package understands. Other types are kept as raw bytes.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeOPT   uint16 = 41
	TypeANY   uint16 = 255

	ClassIN uint16 = 1
)

// Response codes.
const (
	RcodeSuccess  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeNotImp   = 4
	RcodeRefused  = 5
)

var typeNames = map[uint16]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypeMX: "MX",
	TypeTXT: "TXT", TypeAAAA: "AAAA", TypeOPT: "OPT", TypeANY: "ANY",
}

// TypeString gives the name of a record type, or TYPE123 for unknown ones.
func TypeString(t uint16) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", t)
}

// ParseType is the opposite of TypeString.
func ParseType(s string) (uint16, bool) {
	s = strings.ToUpper(s)
	for k, v := range typeNames {
		if v == s {
			return k, true
		}
	}
	var n uint16
	if _, err := fmt.Sscanf(s, "TYPE%d", &n); err == nil {
		return n, true
	}
	return 0, false
}

// RcodeString names a response code.
func RcodeString(r int) string {
	switch r {
	case RcodeSuccess:
		return "NOERROR"
	case RcodeFormErr:
		return "FORMERR"
	case RcodeServFail:
		return "SERVFAIL"
	case RcodeNXDomain:
		return "NXDOMAIN"
	case RcodeNotImp:
		return "NOTIMP"
	case RcodeRefused:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", r)
}

// Header is the fixed 12-byte start of every message, with the flag bits split out.
type Header struct {
	ID     uint16
	QR     bool // this is a response
	Opcode int
	AA     bool // authoritative answer
	TC     bool // truncated
	RD     bool // recursion desired
	RA     bool // recursion available
	Rcode  int
}

// Question is one entry of the question section.
type Question struct {
	Name  string // lower case, ends with a dot
	Type  uint16
	Class uint16
}

// RR is one resource record. Data holds the decoded form for known types.
type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  RData
}

// RData is the typed content of a record.
type RData interface {
	String() string
}

type A struct{ Addr netip.Addr }
type AAAA struct{ Addr netip.Addr }
type NS struct{ Host string }
type CNAME struct{ Target string }
type MX struct {
	Pref uint16
	Host string
}
type TXT struct{ Parts []string }
type SOA struct {
	MName, RName                            string
	Serial, Refresh, Retry, Expire, Minimum uint32
}

// Raw keeps record data of a type this package does not decode (and OPT).
type Raw struct{ Bytes []byte }

func (r A) String() string     { return r.Addr.String() }
func (r AAAA) String() string  { return r.Addr.String() }
func (r NS) String() string    { return r.Host }
func (r CNAME) String() string { return r.Target }
func (r MX) String() string    { return fmt.Sprintf("%d %s", r.Pref, r.Host) }
func (r TXT) String() string {
	q := make([]string, len(r.Parts))
	for i, p := range r.Parts {
		q[i] = fmt.Sprintf("%q", p)
	}
	return strings.Join(q, " ")
}
func (r SOA) String() string {
	return fmt.Sprintf("%s %s %d %d %d %d %d", r.MName, r.RName, r.Serial, r.Refresh, r.Retry, r.Expire, r.Minimum)
}
func (r Raw) String() string { return fmt.Sprintf("\\# %d %x", len(r.Bytes), r.Bytes) }

func (rr RR) String() string {
	return fmt.Sprintf("%s\t%d\tIN\t%s\t%s", rr.Name, rr.TTL, TypeString(rr.Type), rr.Data)
}

// Message is a whole DNS message.
type Message struct {
	Header
	Questions  []Question
	Answers    []RR
	Authority  []RR
	Additional []RR
}

// CanonicalName lower-cases a name and makes sure it ends with one dot.
func CanonicalName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	if s == ".." {
		s = "."
	}
	return s
}

// IsSubdomain reports whether child equals parent or lies below it.
func IsSubdomain(child, parent string) bool {
	child, parent = CanonicalName(child), CanonicalName(parent)
	if parent == "." {
		return true
	}
	return child == parent || strings.HasSuffix(child, "."+parent)
}

// Labels splits a canonical name into its labels ("www.zoo.test." -> www, zoo, test).
func Labels(name string) []string {
	name = strings.TrimSuffix(CanonicalName(name), ".")
	if name == "" {
		return nil
	}
	return strings.Split(name, ".")
}

// Parent removes the first label. The parent of "." is ".".
func Parent(name string) string {
	name = CanonicalName(name)
	if name == "." {
		return "."
	}
	i := strings.Index(name, ".")
	if i == len(name)-1 {
		return "."
	}
	return name[i+1:]
}

// ---------------------------------------------------------------- writing

type packer struct {
	buf   []byte
	names map[string]int // lower-case suffix -> offset, for name compression
}

func (p *packer) u16(v uint16) { p.buf = binary.BigEndian.AppendUint16(p.buf, v) }
func (p *packer) u32(v uint32) { p.buf = binary.BigEndian.AppendUint32(p.buf, v) }

// name writes a domain name, pointing back to an earlier copy of any suffix it can.
func (p *packer) name(n string, compress bool) error {
	labels := Labels(n)
	for i := range labels {
		suffix := strings.Join(labels[i:], ".") + "."
		if compress {
			if off, ok := p.names[suffix]; ok {
				p.u16(0xC000 | uint16(off))
				return nil
			}
			if len(p.buf) < 0x3FFF {
				p.names[suffix] = len(p.buf)
			}
		}
		l := labels[i]
		if len(l) == 0 || len(l) > 63 {
			return fmt.Errorf("bad label %q in %q", l, n)
		}
		p.buf = append(p.buf, byte(len(l)))
		p.buf = append(p.buf, l...)
	}
	p.buf = append(p.buf, 0)
	return nil
}

func (p *packer) rr(r RR) error {
	if err := p.name(r.Name, true); err != nil {
		return err
	}
	p.u16(r.Type)
	p.u16(r.Class)
	p.u32(r.TTL)
	lenAt := len(p.buf)
	p.u16(0)
	start := len(p.buf)
	switch d := r.Data.(type) {
	case A:
		if !d.Addr.Is4() {
			return errors.New("A record needs an IPv4 address")
		}
		b := d.Addr.As4()
		p.buf = append(p.buf, b[:]...)
	case AAAA:
		b := d.Addr.As16()
		p.buf = append(p.buf, b[:]...)
	case NS:
		if err := p.name(d.Host, true); err != nil {
			return err
		}
	case CNAME:
		if err := p.name(d.Target, true); err != nil {
			return err
		}
	case MX:
		p.u16(d.Pref)
		if err := p.name(d.Host, true); err != nil {
			return err
		}
	case SOA:
		if err := p.name(d.MName, true); err != nil {
			return err
		}
		if err := p.name(d.RName, true); err != nil {
			return err
		}
		for _, v := range []uint32{d.Serial, d.Refresh, d.Retry, d.Expire, d.Minimum} {
			p.u32(v)
		}
	case TXT:
		for _, s := range d.Parts {
			if len(s) > 255 {
				return errors.New("TXT string longer than 255 bytes")
			}
			p.buf = append(p.buf, byte(len(s)))
			p.buf = append(p.buf, s...)
		}
	case Raw:
		p.buf = append(p.buf, d.Bytes...)
	default:
		return fmt.Errorf("cannot write record data %T", r.Data)
	}
	n := len(p.buf) - start
	if n > 0xFFFF {
		return errors.New("record data too long")
	}
	binary.BigEndian.PutUint16(p.buf[lenAt:], uint16(n))
	return nil
}

// Pack turns a message into wire bytes.
func (m *Message) Pack() ([]byte, error) {
	p := &packer{buf: make([]byte, 0, 512), names: map[string]int{}}
	p.u16(m.ID)
	var f uint16
	if m.QR {
		f |= 1 << 15
	}
	f |= uint16(m.Opcode&0xF) << 11
	if m.AA {
		f |= 1 << 10
	}
	if m.TC {
		f |= 1 << 9
	}
	if m.RD {
		f |= 1 << 8
	}
	if m.RA {
		f |= 1 << 7
	}
	f |= uint16(m.Rcode & 0xF)
	p.u16(f)
	p.u16(uint16(len(m.Questions)))
	p.u16(uint16(len(m.Answers)))
	p.u16(uint16(len(m.Authority)))
	p.u16(uint16(len(m.Additional)))
	for _, q := range m.Questions {
		if err := p.name(q.Name, true); err != nil {
			return nil, err
		}
		p.u16(q.Type)
		p.u16(q.Class)
	}
	for _, sec := range [][]RR{m.Answers, m.Authority, m.Additional} {
		for _, r := range sec {
			if err := p.rr(r); err != nil {
				return nil, err
			}
		}
	}
	return p.buf, nil
}

// ---------------------------------------------------------------- reading

// ErrShort means the message ended in the middle of something.
var ErrShort = errors.New("dns: message too short")

type unpacker struct {
	buf []byte
	off int
}

func (u *unpacker) u8() (byte, error) {
	if u.off+1 > len(u.buf) {
		return 0, ErrShort
	}
	v := u.buf[u.off]
	u.off++
	return v, nil
}

func (u *unpacker) u16() (uint16, error) {
	if u.off+2 > len(u.buf) {
		return 0, ErrShort
	}
	v := binary.BigEndian.Uint16(u.buf[u.off:])
	u.off += 2
	return v, nil
}

func (u *unpacker) u32() (uint32, error) {
	if u.off+4 > len(u.buf) {
		return 0, ErrShort
	}
	v := binary.BigEndian.Uint32(u.buf[u.off:])
	u.off += 4
	return v, nil
}

// name reads a possibly compressed name. Pointers may only point backwards,
// which also rules out loops.
func (u *unpacker) name() (string, error) {
	var sb strings.Builder
	off := u.off
	jumped := false
	total := 0
	for {
		if off >= len(u.buf) {
			return "", ErrShort
		}
		l := int(u.buf[off])
		switch {
		case l == 0:
			off++
			if !jumped {
				u.off = off
			}
			if sb.Len() == 0 {
				return ".", nil
			}
			return strings.ToLower(sb.String()), nil
		case l&0xC0 == 0xC0:
			if off+2 > len(u.buf) {
				return "", ErrShort
			}
			ptr := int(binary.BigEndian.Uint16(u.buf[off:]) & 0x3FFF)
			if ptr >= off {
				return "", errors.New("dns: compression pointer does not point backwards")
			}
			if !jumped {
				u.off = off + 2
			}
			jumped = true
			off = ptr
		case l&0xC0 != 0:
			return "", errors.New("dns: unknown label type")
		default:
			if off+1+l > len(u.buf) {
				return "", ErrShort
			}
			total += l + 1
			if total > 255 {
				return "", errors.New("dns: name longer than 255 bytes")
			}
			sb.Write(u.buf[off+1 : off+1+l])
			sb.WriteByte('.')
			off += 1 + l
		}
	}
}

func (u *unpacker) rr() (RR, error) {
	var r RR
	var err error
	if r.Name, err = u.name(); err != nil {
		return r, err
	}
	if r.Type, err = u.u16(); err != nil {
		return r, err
	}
	if r.Class, err = u.u16(); err != nil {
		return r, err
	}
	if r.TTL, err = u.u32(); err != nil {
		return r, err
	}
	n, err := u.u16()
	if err != nil {
		return r, err
	}
	end := u.off + int(n)
	if end > len(u.buf) {
		return r, ErrShort
	}
	sub := &unpacker{buf: u.buf[:end], off: u.off}
	switch r.Type {
	case TypeA:
		if n != 4 {
			return r, errors.New("dns: A record is not 4 bytes")
		}
		r.Data = A{netip.AddrFrom4([4]byte(u.buf[u.off:end]))}
	case TypeAAAA:
		if n != 16 {
			return r, errors.New("dns: AAAA record is not 16 bytes")
		}
		r.Data = AAAA{netip.AddrFrom16([16]byte(u.buf[u.off:end]))}
	case TypeNS:
		h, err := sub.name()
		if err != nil {
			return r, err
		}
		r.Data = NS{h}
	case TypeCNAME:
		h, err := sub.name()
		if err != nil {
			return r, err
		}
		r.Data = CNAME{h}
	case TypeMX:
		pref, err := sub.u16()
		if err != nil {
			return r, err
		}
		h, err := sub.name()
		if err != nil {
			return r, err
		}
		r.Data = MX{pref, h}
	case TypeSOA:
		var s SOA
		if s.MName, err = sub.name(); err != nil {
			return r, err
		}
		if s.RName, err = sub.name(); err != nil {
			return r, err
		}
		for _, f := range []*uint32{&s.Serial, &s.Refresh, &s.Retry, &s.Expire, &s.Minimum} {
			if *f, err = sub.u32(); err != nil {
				return r, err
			}
		}
		r.Data = s
	case TypeTXT:
		var t TXT
		for sub.off < end {
			l, _ := sub.u8()
			if sub.off+int(l) > end {
				return r, ErrShort
			}
			t.Parts = append(t.Parts, string(u.buf[sub.off:sub.off+int(l)]))
			sub.off += int(l)
		}
		r.Data = t
	default:
		r.Data = Raw{append([]byte(nil), u.buf[u.off:end]...)}
	}
	switch r.Type {
	case TypeNS, TypeCNAME, TypeMX, TypeSOA:
		if sub.off != end {
			return r, errors.New("dns: record data longer than its content")
		}
	}
	u.off = end
	return r, nil
}

// Unpack reads wire bytes into a message.
func Unpack(b []byte) (*Message, error) {
	u := &unpacker{buf: b}
	m := &Message{}
	var err error
	if m.ID, err = u.u16(); err != nil {
		return nil, err
	}
	f, err := u.u16()
	if err != nil {
		return nil, err
	}
	m.QR = f&(1<<15) != 0
	m.Opcode = int(f>>11) & 0xF
	m.AA = f&(1<<10) != 0
	m.TC = f&(1<<9) != 0
	m.RD = f&(1<<8) != 0
	m.RA = f&(1<<7) != 0
	m.Rcode = int(f & 0xF)
	var counts [4]uint16
	for i := range counts {
		if counts[i], err = u.u16(); err != nil {
			return nil, err
		}
	}
	// Every question takes at least 5 bytes and every record 11, so a count that
	// cannot fit in the rest of the message is rejected before any allocation.
	rest := len(b) - u.off
	if int(counts[0])*5+(int(counts[1])+int(counts[2])+int(counts[3]))*11 > rest {
		return nil, ErrShort
	}
	for i := 0; i < int(counts[0]); i++ {
		var q Question
		if q.Name, err = u.name(); err != nil {
			return nil, err
		}
		if q.Type, err = u.u16(); err != nil {
			return nil, err
		}
		if q.Class, err = u.u16(); err != nil {
			return nil, err
		}
		m.Questions = append(m.Questions, q)
	}
	for s, dst := range []*[]RR{&m.Answers, &m.Authority, &m.Additional} {
		for i := 0; i < int(counts[s+1]); i++ {
			r, err := u.rr()
			if err != nil {
				return nil, err
			}
			*dst = append(*dst, r)
		}
	}
	return m, nil
}

// OPT returns the EDNS record of a message, if there is one.
func (m *Message) OPT() (RR, bool) {
	for _, r := range m.Additional {
		if r.Type == TypeOPT {
			return r, true
		}
	}
	return RR{}, false
}

// NewOPT builds an EDNS record that announces how large a UDP answer may be.
func NewOPT(udpSize uint16) RR {
	return RR{Name: ".", Type: TypeOPT, Class: udpSize, TTL: 0, Data: Raw{}}
}
