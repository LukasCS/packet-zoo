// Package geo reads MaxMind DB files (the .mmdb format) without an outside library,
// following the published format description (maxmind.github.io/MaxMind-DB).
// It is used with the free DB-IP "IP to City Lite" database to place traceroute hops on a map.
package geo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/netip"
	"os"
)

// DB is an opened database, held fully in memory.
type DB struct {
	buf        []byte
	nodeCount  uint32
	recordSize uint32
	ipVersion  uint16
	treeSize   int
	data       []byte // the data section
	ipv4Start  uint32 // node where IPv4 addresses start in an IPv6 tree
	Meta       map[string]any
}

var marker = []byte("\xAB\xCD\xEFMaxMind.com")

// Open reads a whole .mmdb file.
func Open(path string) (*DB, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return FromBytes(b)
}

// FromBytes uses b as the database.
func FromBytes(b []byte) (*DB, error) {
	from := max(0, len(b)-128*1024)
	i := bytes.LastIndex(b[from:], marker)
	if i < 0 {
		return nil, errors.New("geo: no MaxMind DB metadata found")
	}
	metaStart := from + i + len(marker)
	d := &decoder{buf: b[metaStart:]}
	v, _, err := d.decode(0)
	if err != nil {
		return nil, fmt.Errorf("geo: metadata: %w", err)
	}
	meta, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("geo: metadata is not a map")
	}
	db := &DB{buf: b, Meta: meta}
	db.nodeCount = uint32(asUint(meta["node_count"]))
	db.recordSize = uint32(asUint(meta["record_size"]))
	db.ipVersion = uint16(asUint(meta["ip_version"]))
	if db.recordSize != 24 && db.recordSize != 28 && db.recordSize != 32 {
		return nil, fmt.Errorf("geo: record size %d is not supported", db.recordSize)
	}
	db.treeSize = int(db.recordSize) * 2 / 8 * int(db.nodeCount)
	if db.treeSize+16 > metaStart {
		return nil, errors.New("geo: search tree is larger than the file")
	}
	db.data = b[db.treeSize+16 : metaStart-len(marker)]
	if db.ipVersion == 6 {
		// IPv4 addresses live under ::/96; walk 96 zero bits once.
		n := uint32(0)
		for i := 0; i < 96 && n < db.nodeCount; i++ {
			n = db.record(n, 0)
		}
		db.ipv4Start = n
	}
	return db, nil
}

func asUint(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case uint32:
		return uint64(x)
	case uint16:
		return uint64(x)
	case int32:
		return uint64(x)
	}
	return 0
}

// record reads the left (bit 0) or right (bit 1) record of a node.
func (db *DB) record(node uint32, bit int) uint32 {
	switch db.recordSize {
	case 24:
		o := int(node) * 6
		b := db.buf[o+bit*3 : o+bit*3+3]
		return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	case 28:
		o := int(node) * 7
		if bit == 0 {
			return uint32(db.buf[o+3]&0xF0)<<20 | uint32(db.buf[o])<<16 | uint32(db.buf[o+1])<<8 | uint32(db.buf[o+2])
		}
		return uint32(db.buf[o+3]&0x0F)<<24 | uint32(db.buf[o+4])<<16 | uint32(db.buf[o+5])<<8 | uint32(db.buf[o+6])
	default:
		o := int(node)*8 + bit*4
		return binary.BigEndian.Uint32(db.buf[o:])
	}
}

// Lookup returns the record stored for an address, or nil if there is none.
// prefix is the length of the network the record belongs to.
func (db *DB) Lookup(addr netip.Addr) (rec map[string]any, prefix int, err error) {
	addr = addr.Unmap()
	var bits []byte
	node := uint32(0)
	if addr.Is4() {
		a := addr.As4()
		bits = a[:]
		if db.ipVersion == 6 {
			node = db.ipv4Start
		}
	} else {
		if db.ipVersion == 4 {
			return nil, 0, errors.New("geo: this database holds only IPv4 addresses")
		}
		a := addr.As16()
		bits = a[:]
	}
	for i := 0; i < len(bits)*8; i++ {
		if node >= db.nodeCount {
			break
		}
		bit := int(bits[i/8]>>(7-uint(i%8))) & 1
		node = db.record(node, bit)
		prefix = i + 1
	}
	switch {
	case node == db.nodeCount:
		return nil, prefix, nil
	case node < db.nodeCount:
		return nil, 0, errors.New("geo: search tree ended inside a node")
	}
	off := int(node-db.nodeCount) - 16
	if off < 0 || off >= len(db.data) {
		return nil, 0, errors.New("geo: data offset outside the data section")
	}
	d := &decoder{buf: db.data}
	v, _, err := d.decode(off)
	if err != nil {
		return nil, 0, err
	}
	m, _ := v.(map[string]any)
	return m, prefix, nil
}

// Place is the part of a DB-IP city record the map uses.
type Place struct {
	City      string  `json:"city,omitempty"`
	Region    string  `json:"region,omitempty"`
	Country   string  `json:"country,omitempty"`
	Latitude  float64 `json:"lat"`
	Longitude float64 `json:"lon"`
}

// Locate returns the place of an address, or false if the database has none
// (private and reserved addresses never have one).
func (db *DB) Locate(addr netip.Addr) (Place, bool) {
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || !addr.IsGlobalUnicast() {
		return Place{}, false
	}
	m, _, err := db.Lookup(addr)
	if err != nil || m == nil {
		return Place{}, false
	}
	p := Place{City: str(m["city"]), Region: str(m["state1"]), Country: str(m["country_code"])}
	lat, ok1 := num(m["latitude"])
	lon, ok2 := num(m["longitude"])
	if !ok1 || !ok2 {
		return Place{}, false
	}
	p.Latitude, p.Longitude = lat, lon
	return p, true
}

func str(v any) string { s, _ := v.(string); return s }

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	}
	return 0, false
}

// ---------------------------------------------------------------- data section

type decoder struct {
	buf   []byte
	depth int
}

var errBad = errors.New("geo: broken data section")

// decode reads the value at offset and returns it with the offset after it.
func (d *decoder) decode(off int) (any, int, error) {
	if off >= len(d.buf) {
		return nil, 0, errBad
	}
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > 64 {
		return nil, 0, errors.New("geo: values nested too deep")
	}
	ctrl := d.buf[off]
	off++
	typ := int(ctrl >> 5)
	if typ == 1 { // pointer
		ss := int(ctrl>>3) & 3
		vvv := int(ctrl & 7)
		var p int
		need := ss + 1
		if off+need > len(d.buf) {
			return nil, 0, errBad
		}
		b := d.buf[off : off+need]
		switch ss {
		case 0:
			p = vvv<<8 | int(b[0])
		case 1:
			p = (vvv<<16 | int(b[0])<<8 | int(b[1])) + 2048
		case 2:
			p = (vvv<<24 | int(b[0])<<16 | int(b[1])<<8 | int(b[2])) + 526336
		case 3:
			p = int(binary.BigEndian.Uint32(b))
		}
		v, _, err := d.decode(p)
		return v, off + need, err
	}
	if typ == 0 { // extended type
		if off >= len(d.buf) {
			return nil, 0, errBad
		}
		typ = 7 + int(d.buf[off])
		off++
	}
	size := int(ctrl & 0x1F)
	switch size {
	case 29:
		if off+1 > len(d.buf) {
			return nil, 0, errBad
		}
		size = 29 + int(d.buf[off])
		off++
	case 30:
		if off+2 > len(d.buf) {
			return nil, 0, errBad
		}
		size = 285 + int(binary.BigEndian.Uint16(d.buf[off:]))
		off += 2
	case 31:
		if off+3 > len(d.buf) {
			return nil, 0, errBad
		}
		size = 65821 + (int(d.buf[off])<<16 | int(d.buf[off+1])<<8 | int(d.buf[off+2]))
		off += 3
	}
	payload := func() ([]byte, error) {
		if off+size > len(d.buf) {
			return nil, errBad
		}
		return d.buf[off : off+size], nil
	}
	switch typ {
	case 2: // UTF-8 string
		b, err := payload()
		return string(b), off + size, err
	case 3: // double
		if size != 8 {
			return nil, 0, errBad
		}
		b, err := payload()
		if err != nil {
			return nil, 0, err
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b)), off + 8, nil
	case 4: // bytes
		b, err := payload()
		return append([]byte(nil), b...), off + size, err
	case 5, 6, 9: // unsigned integers of up to 2, 4, 8 bytes
		b, err := payload()
		if err != nil || size > 8 {
			return nil, 0, errBad
		}
		var v uint64
		for _, x := range b {
			v = v<<8 | uint64(x)
		}
		switch typ {
		case 5:
			return uint16(v), off + size, nil
		case 6:
			return uint32(v), off + size, nil
		}
		return v, off + size, nil
	case 8: // int32
		b, err := payload()
		if err != nil || size > 4 {
			return nil, 0, errBad
		}
		var v uint32
		for _, x := range b {
			v = v<<8 | uint32(x)
		}
		return int32(v), off + size, nil
	case 10: // uint128
		b, err := payload()
		if err != nil {
			return nil, 0, err
		}
		return new(big.Int).SetBytes(b), off + size, nil
	case 7: // map
		m := make(map[string]any, size)
		for i := 0; i < size; i++ {
			k, next, err := d.decode(off)
			if err != nil {
				return nil, 0, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, 0, errors.New("geo: map key is not a string")
			}
			v, next2, err := d.decode(next)
			if err != nil {
				return nil, 0, err
			}
			m[ks] = v
			off = next2
		}
		return m, off, nil
	case 11: // array
		a := make([]any, 0, size)
		for i := 0; i < size; i++ {
			v, next, err := d.decode(off)
			if err != nil {
				return nil, 0, err
			}
			a = append(a, v)
			off = next
		}
		return a, off, nil
	case 14: // boolean: the value is the size
		return size != 0, off, nil
	case 15: // float
		if size != 4 {
			return nil, 0, errBad
		}
		b, err := payload()
		if err != nil {
			return nil, 0, err
		}
		return math.Float32frombits(binary.BigEndian.Uint32(b)), off + 4, nil
	}
	return nil, 0, fmt.Errorf("geo: unknown data type %d", typ)
}
