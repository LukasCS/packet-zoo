package geo

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"
)

// buildDB writes a small database by hand: one network with a record, the rest empty.
// It checks the reader against the format description, for all three record sizes.
func buildDB(t *testing.T, recordSize int, network netip.Prefix, ipVersion int) []byte {
	t.Helper()
	bitsTotal := network.Bits()
	addr := network.Addr()
	var bits []byte
	if ipVersion == 6 && addr.Is4() {
		// In an IPv6 tree, IPv4 addresses are stored under ::a.b.c.d (the first 96 bits are zero).
		a := addr.As16()
		a[10], a[11] = 0, 0
		bits = a[:]
		bitsTotal += 96
	} else if addr.Is4() {
		a := addr.As4()
		bits = a[:]
	} else {
		a := addr.As16()
		bits = a[:]
	}
	nodeCount := bitsTotal
	// data section: a map {"city": "Lab", "latitude": -20.2, "longitude": -70.1, "n": uint32 7}
	var data []byte
	str := func(s string) { data = append(data, byte(2<<5|len(s))); data = append(data, s...) }
	data = append(data, byte(7<<5|4))
	str("city")
	str("Lab")
	str("latitude")
	data = append(data, byte(3<<5|8))
	data = binary.BigEndian.AppendUint64(data, math.Float64bits(-20.2))
	str("longitude")
	data = append(data, byte(3<<5|8))
	data = binary.BigEndian.AppendUint64(data, math.Float64bits(-70.1))
	str("n")
	data = append(data, byte(6<<5|1), 7)

	put := func(buf []byte, node int, left, right uint32) {
		switch recordSize {
		case 24:
			o := node * 6
			buf[o], buf[o+1], buf[o+2] = byte(left>>16), byte(left>>8), byte(left)
			buf[o+3], buf[o+4], buf[o+5] = byte(right>>16), byte(right>>8), byte(right)
		case 28:
			o := node * 7
			buf[o], buf[o+1], buf[o+2] = byte(left>>16), byte(left>>8), byte(left)
			buf[o+3] = byte(left>>20)&0xF0 | byte(right>>24)&0x0F
			buf[o+4], buf[o+5], buf[o+6] = byte(right>>16), byte(right>>8), byte(right)
		case 32:
			o := node * 8
			binary.BigEndian.PutUint32(buf[o:], left)
			binary.BigEndian.PutUint32(buf[o+4:], right)
		}
	}
	tree := make([]byte, recordSize*2/8*nodeCount)
	empty := uint32(nodeCount)
	for i := 0; i < nodeCount; i++ {
		bit := int(bits[i/8]>>(7-uint(i%8))) & 1
		next := uint32(i + 1)
		if i == nodeCount-1 {
			next = uint32(nodeCount) + 16 // data offset 0
		}
		if bit == 0 {
			put(tree, i, next, empty)
		} else {
			put(tree, i, empty, next)
		}
	}
	out := append(tree, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, marker...)
	// metadata map {node_count, record_size, ip_version}
	meta := []byte{byte(7<<5 | 3)}
	for _, kv := range []struct {
		k string
		v uint32
	}{{"node_count", uint32(nodeCount)}, {"record_size", uint32(recordSize)}, {"ip_version", uint32(ipVersion)}} {
		meta = append(meta, byte(2<<5|len(kv.k)))
		meta = append(meta, kv.k...)
		meta = append(meta, byte(6<<5|4))
		meta = binary.BigEndian.AppendUint32(meta, kv.v)
	}
	return append(out, meta...)
}

func TestReaderOnHandBuiltDatabases(t *testing.T) {
	for _, rs := range []int{24, 28, 32} {
		for _, v := range []int{4, 6} {
			b := buildDB(t, rs, netip.MustParsePrefix("203.0.113.0/24"), v)
			db, err := FromBytes(b)
			if err != nil {
				t.Fatalf("record size %d, IPv%d: %v", rs, v, err)
			}
			m, prefix, err := db.Lookup(netip.MustParseAddr("203.0.113.77"))
			if err != nil || m == nil {
				t.Fatalf("record size %d, IPv%d: %v %v", rs, v, m, err)
			}
			if m["city"] != "Lab" || m["latitude"] != -20.2 || m["n"] != uint32(7) {
				t.Errorf("record size %d, IPv%d: %v", rs, v, m)
			}
			wantPrefix := 24
			if v == 6 {
				wantPrefix = 24 // counted from the start of the IPv4 part
			}
			if prefix != wantPrefix {
				t.Errorf("prefix %d", prefix)
			}
			if m, _, _ := db.Lookup(netip.MustParseAddr("203.0.114.1")); m != nil {
				t.Errorf("record size %d, IPv%d: an address outside the network found %v", rs, v, m)
			}
		}
	}
}

func TestPrivateAddressesAreNeverLocated(t *testing.T) {
	b := buildDB(t, 24, netip.MustParsePrefix("10.0.0.0/8"), 4)
	db, err := FromBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Locate(netip.MustParseAddr("10.1.2.3")); ok {
		t.Fatal("a private address got a place")
	}
}

func TestBrokenDataIsAnError(t *testing.T) {
	b := buildDB(t, 24, netip.MustParsePrefix("203.0.113.0/24"), 4)
	if _, err := FromBytes(b[:len(b)-200]); err == nil {
		t.Fatal("a cut file was accepted")
	}
	d := &decoder{buf: []byte{byte(2<<5 | 10), 'a'}}
	if _, _, err := d.decode(0); err == nil {
		t.Fatal("a string longer than the data was accepted")
	}
	loop := &decoder{buf: []byte{byte(1<<5 | 0), 0}} // a pointer to itself
	if _, _, err := loop.decode(0); err == nil {
		t.Fatal("a pointer loop was accepted")
	}
}
