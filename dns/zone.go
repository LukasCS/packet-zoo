package dns

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Zone is the data one authoritative server holds for one origin.
type Zone struct {
	Origin string
	SOA    RR
	// records[name][type] -> records of that name and type
	records map[string]map[uint16][]RR
}

// NewZone makes an empty zone.
func NewZone(origin string) *Zone {
	return &Zone{Origin: CanonicalName(origin), records: map[string]map[uint16][]RR{}}
}

// Add puts one record into the zone. Records outside the origin are refused.
func (z *Zone) Add(r RR) error {
	r.Name = CanonicalName(r.Name)
	if !IsSubdomain(r.Name, z.Origin) {
		return fmt.Errorf("%s is outside zone %s", r.Name, z.Origin)
	}
	if r.Class == 0 {
		r.Class = ClassIN
	}
	switch d := r.Data.(type) {
	case NS:
		r.Data = NS{CanonicalName(d.Host)}
	case CNAME:
		r.Data = CNAME{CanonicalName(d.Target)}
	case MX:
		r.Data = MX{d.Pref, CanonicalName(d.Host)}
	}
	if r.Type == TypeSOA {
		if r.Name != z.Origin {
			return fmt.Errorf("SOA must be at the zone origin %s", z.Origin)
		}
		z.SOA = r
	}
	m := z.records[r.Name]
	if m == nil {
		m = map[uint16][]RR{}
		z.records[r.Name] = m
	}
	m[r.Type] = append(m[r.Type], r)
	return nil
}

// Lookup returns the records of one name and type.
func (z *Zone) Lookup(name string, t uint16) []RR {
	return z.records[CanonicalName(name)][t]
}

// Names lists every owner name in the zone, sorted.
func (z *Zone) Names() []string {
	out := make([]string, 0, len(z.records))
	for n := range z.records {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (z *Zone) nameExists(name string) bool {
	if _, ok := z.records[name]; ok {
		return true
	}
	// An "empty non-terminal" (a name with nothing of its own but names below it) also exists.
	for n := range z.records {
		if strings.HasSuffix(n, "."+name) {
			return true
		}
	}
	return false
}

// LoadZoneFile reads a zone file in the usual master file format (RFC 1035 section 5).
// Supported: $ORIGIN, $TTL, @, relative names, a blank owner meaning "same as before",
// parentheses across lines, comments after ";", quoted TXT strings, and the types A,
// AAAA, NS, CNAME, MX, TXT and SOA.
func LoadZoneFile(path string) (*Zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseZone(f, "")
}

// ParseZone reads a zone from r. origin may be empty if the text sets $ORIGIN.
func ParseZone(r io.Reader, origin string) (*Zone, error) {
	var z *Zone
	if origin != "" {
		z = NewZone(origin)
	}
	ttl := uint32(3600)
	last := ""
	lines, err := logicalLines(r)
	if err != nil {
		return nil, err
	}
	for _, ln := range lines {
		toks := ln.tokens
		if len(toks) == 0 {
			continue
		}
		switch strings.ToUpper(toks[0]) {
		case "$ORIGIN":
			if len(toks) != 2 {
				return nil, fmt.Errorf("line %d: $ORIGIN needs one name", ln.no)
			}
			origin = CanonicalName(toks[1])
			if z == nil {
				z = NewZone(origin)
			}
			continue
		case "$TTL":
			if len(toks) != 2 {
				return nil, fmt.Errorf("line %d: $TTL needs one number", ln.no)
			}
			v, err := strconv.ParseUint(toks[1], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("line %d: %v", ln.no, err)
			}
			ttl = uint32(v)
			continue
		}
		if z == nil {
			return nil, fmt.Errorf("line %d: record before $ORIGIN", ln.no)
		}
		owner := last
		if !ln.indented {
			owner = absolute(toks[0], origin)
			toks = toks[1:]
		}
		if owner == "" {
			return nil, fmt.Errorf("line %d: no owner name", ln.no)
		}
		last = owner
		rec := RR{Name: owner, Class: ClassIN, TTL: ttl}
		// TTL and class may come in either order before the type.
		for len(toks) > 0 {
			if v, err := strconv.ParseUint(toks[0], 10, 32); err == nil {
				rec.TTL = uint32(v)
				toks = toks[1:]
				continue
			}
			if strings.EqualFold(toks[0], "IN") {
				toks = toks[1:]
				continue
			}
			break
		}
		if len(toks) == 0 {
			return nil, fmt.Errorf("line %d: no record type", ln.no)
		}
		t, ok := ParseType(toks[0])
		if !ok {
			return nil, fmt.Errorf("line %d: unknown type %q", ln.no, toks[0])
		}
		rec.Type = t
		args := toks[1:]
		need := func(n int) error {
			if len(args) != n {
				return fmt.Errorf("line %d: %s needs %d values, got %d", ln.no, TypeString(t), n, len(args))
			}
			return nil
		}
		switch t {
		case TypeA, TypeAAAA:
			if err := need(1); err != nil {
				return nil, err
			}
			a, err := netip.ParseAddr(args[0])
			if err != nil || (t == TypeA) != a.Is4() {
				return nil, fmt.Errorf("line %d: bad address %q for %s", ln.no, args[0], TypeString(t))
			}
			if t == TypeA {
				rec.Data = A{a}
			} else {
				rec.Data = AAAA{a}
			}
		case TypeNS:
			if err := need(1); err != nil {
				return nil, err
			}
			rec.Data = NS{absolute(args[0], origin)}
		case TypeCNAME:
			if err := need(1); err != nil {
				return nil, err
			}
			rec.Data = CNAME{absolute(args[0], origin)}
		case TypeMX:
			if err := need(2); err != nil {
				return nil, err
			}
			p, err := strconv.ParseUint(args[0], 10, 16)
			if err != nil {
				return nil, fmt.Errorf("line %d: %v", ln.no, err)
			}
			rec.Data = MX{uint16(p), absolute(args[1], origin)}
		case TypeTXT:
			if len(args) == 0 {
				return nil, fmt.Errorf("line %d: TXT needs at least one string", ln.no)
			}
			rec.Data = TXT{args}
		case TypeSOA:
			if err := need(7); err != nil {
				return nil, err
			}
			var nums [5]uint32
			for i := range nums {
				v, err := strconv.ParseUint(args[2+i], 10, 32)
				if err != nil {
					return nil, fmt.Errorf("line %d: %v", ln.no, err)
				}
				nums[i] = uint32(v)
			}
			rec.Data = SOA{absolute(args[0], origin), absolute(args[1], origin), nums[0], nums[1], nums[2], nums[3], nums[4]}
		default:
			return nil, fmt.Errorf("line %d: type %s cannot be written in a zone file here", ln.no, TypeString(t))
		}
		if err := z.Add(rec); err != nil {
			return nil, fmt.Errorf("line %d: %v", ln.no, err)
		}
	}
	if z == nil {
		return nil, fmt.Errorf("zone has no $ORIGIN")
	}
	if z.SOA.Data == nil {
		return nil, fmt.Errorf("zone %s has no SOA record", z.Origin)
	}
	return z, nil
}

func absolute(name, origin string) string {
	if name == "@" {
		return origin
	}
	if strings.HasSuffix(name, ".") {
		return CanonicalName(name)
	}
	if origin == "." {
		return CanonicalName(name)
	}
	return CanonicalName(name + "." + origin)
}

type logicalLine struct {
	no       int
	indented bool
	tokens   []string
}

// logicalLines joins lines inside parentheses, drops comments and splits into tokens.
// A quoted string stays one token without its quotes.
func logicalLines(r io.Reader) ([]logicalLine, error) {
	sc := bufio.NewScanner(r)
	var out []logicalLine
	var cur *logicalLine
	depth := 0
	no := 0
	for sc.Scan() {
		no++
		line := sc.Text()
		if cur == nil {
			cur = &logicalLine{no: no, indented: len(line) > 0 && (line[0] == ' ' || line[0] == '\t')}
		}
		i := 0
		for i < len(line) {
			c := line[i]
			switch {
			case c == ';':
				i = len(line)
			case c == ' ' || c == '\t':
				i++
			case c == '(':
				depth++
				i++
			case c == ')':
				depth--
				if depth < 0 {
					return nil, fmt.Errorf("line %d: ')' without '('", no)
				}
				i++
			case c == '"':
				j := i + 1
				var sb strings.Builder
				for j < len(line) && line[j] != '"' {
					if line[j] == '\\' && j+1 < len(line) {
						j++
					}
					sb.WriteByte(line[j])
					j++
				}
				if j >= len(line) {
					return nil, fmt.Errorf("line %d: unclosed quote", no)
				}
				cur.tokens = append(cur.tokens, sb.String())
				i = j + 1
			default:
				j := i
				for j < len(line) && !strings.ContainsRune(" \t;()\"", rune(line[j])) {
					j++
				}
				cur.tokens = append(cur.tokens, line[i:j])
				i = j
			}
		}
		if depth == 0 {
			out = append(out, *cur)
			cur = nil
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unclosed '(' at end of file")
	}
	return out, sc.Err()
}
