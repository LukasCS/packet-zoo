package dns

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func labZone(t *testing.T, file string) *Zone {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	z, err := LoadZoneFile(filepath.Join(filepath.Dir(here), "..", "lab", "zones", file))
	if err != nil {
		t.Fatal(err)
	}
	return z
}

// A query that dig 9.18.39 sent for "www.zoo.test A +norec", taken from a tcpdump
// capture on the loopback interface (the DNS part of the UDP packet). It carries an
// EDNS record with a DNS cookie option.
const digQuery = "91eb00200001000000000001037777770" + "37a6f6f0474657374000001000100002904d000000000000c000a000832173a6f4f1cced5"

func TestReadsARealDigQuery(t *testing.T) {
	b, err := hex.DecodeString(digQuery)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0x91eb || m.RD || len(m.Questions) != 1 || m.Questions[0] != (Question{"www.zoo.test.", TypeA, ClassIN}) {
		t.Fatalf("%+v", m)
	}
	opt, ok := m.OPT()
	if !ok || opt.Class != 1232 {
		t.Fatalf("EDNS record %+v", opt)
	}
	s := &Server{Zones: []*Zone{labZone(t, "zoo.zone")}}
	resp, err := Unpack(s.Handle(b, 512))
	if err != nil || resp.ID != 0x91eb || !resp.AA || len(resp.Answers) != 1 {
		t.Fatalf("%+v %v", resp, err)
	}
}

func TestRoundTripKeepsEveryRecordType(t *testing.T) {
	m := &Message{
		Header:    Header{ID: 0xBEEF, QR: true, AA: true, RD: true, Rcode: RcodeNXDomain},
		Questions: []Question{{"www.zoo.test.", TypeA, ClassIN}},
		Answers: []RR{
			{"www.zoo.test.", TypeA, ClassIN, 300, A{netip.MustParseAddr("192.0.2.80")}},
			{"www.zoo.test.", TypeAAAA, ClassIN, 300, AAAA{netip.MustParseAddr("2001:db8::80")}},
			{"zoo.test.", TypeMX, ClassIN, 60, MX{10, "mail.zoo.test."}},
			{"penguins.zoo.test.", TypeCNAME, ClassIN, 1, CNAME{"www.zoo.test."}},
			{"zoo.test.", TypeTXT, ClassIN, 5, TXT{[]string{"a b", "", "c\"d"}}},
		},
		Authority: []RR{
			{"zoo.test.", TypeSOA, ClassIN, 60, SOA{"ns1.zoo.test.", "keeper.zoo.test.", 1, 2, 3, 4, 5}},
			{"zoo.test.", TypeNS, ClassIN, 60, NS{"ns1.zoo.test."}},
		},
		Additional: []RR{{"x.zoo.test.", 99, ClassIN, 7, Raw{[]byte{1, 2, 3}}}, NewOPT(1232)},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := got.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, b2) {
		t.Fatalf("packing the parsed message gave other bytes")
	}
	if got.Header != m.Header {
		t.Fatalf("header %+v, want %+v", got.Header, m.Header)
	}
	for i, rr := range m.Answers {
		if got.Answers[i].String() != rr.String() {
			t.Errorf("answer %d: %s, want %s", i, got.Answers[i], rr)
		}
	}
	if got.Authority[0].String() != m.Authority[0].String() {
		t.Errorf("SOA %s", got.Authority[0])
	}
}

func TestNamesAreCompressed(t *testing.T) {
	m := &Message{Questions: []Question{{"www.zoo.test.", TypeA, ClassIN}}}
	for i := 0; i < 10; i++ {
		m.Answers = append(m.Answers, RR{"www.zoo.test.", TypeA, ClassIN, 1, A{netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})}})
	}
	b, _ := m.Pack()
	// header 12 + question 14+4 + 10 answers of (2 pointer + 10 fixed + 4 address)
	if len(b) != 12+18+10*16 {
		t.Fatalf("message is %d bytes, compression did not work", len(b))
	}
}

func TestBrokenMessagesGiveErrorsNotPanics(t *testing.T) {
	m := &Message{Questions: []Question{{"www.zoo.test.", TypeA, ClassIN}},
		Answers: []RR{{"www.zoo.test.", TypeMX, ClassIN, 1, MX{1, "mail.zoo.test."}}}}
	b, _ := m.Pack()
	for n := 0; n < len(b); n++ {
		if _, err := Unpack(b[:n]); err == nil {
			t.Fatalf("a message cut to %d of %d bytes was accepted", n, len(b))
		}
	}
	// A pointer to itself must not loop forever.
	loop := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1}
	if _, err := Unpack(loop); err == nil {
		t.Fatal("a name pointing to itself was accepted")
	}
	// Counts that promise more than the message holds.
	huge := []byte{0, 1, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0}
	if _, err := Unpack(huge); err == nil {
		t.Fatal("65535 questions in 12 bytes were accepted")
	}
}

func FuzzUnpack(f *testing.F) {
	m := &Message{Questions: []Question{{"www.zoo.test.", TypeA, ClassIN}},
		Answers: []RR{{"www.zoo.test.", TypeSOA, ClassIN, 1, SOA{"a.", "b.", 1, 2, 3, 4, 5}}}}
	b, _ := m.Pack()
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Unpack(data)
		if err != nil {
			return
		}
		// Whatever parses must also pack.
		if _, err := got.Pack(); err != nil && !strings.Contains(err.Error(), "label") && !strings.Contains(err.Error(), "A record") {
			t.Fatalf("parsed but cannot pack: %v", err)
		}
	})
}

func TestZoneFileParsing(t *testing.T) {
	z := labZone(t, "zoo.zone")
	if z.Origin != "zoo.test." {
		t.Fatal(z.Origin)
	}
	soa := z.SOA.Data.(SOA)
	if soa.Serial != 2026121001 || soa.Minimum != 60 || z.SOA.TTL != 300 {
		t.Fatalf("SOA %v ttl %d", soa, z.SOA.TTL)
	}
	if got := z.Lookup("www.zoo.test", TypeAAAA); len(got) != 1 || got[0].Data.(AAAA).Addr.String() != "2001:db8::80" {
		t.Fatalf("blank owner line did not belong to www: %v", got)
	}
	if got := z.Lookup("lion.zoo.test.", TypeCNAME); got[0].Data.(CNAME).Target != "parrot.aviary.test." {
		t.Fatal(got)
	}
	if got := z.Lookup("zoo.test.", TypeTXT); len(got[0].Data.(TXT).Parts) != 2 {
		t.Fatal(got)
	}
	if _, err := ParseZone(strings.NewReader("$ORIGIN x.\n@ IN A 1.2.3.4\n"), ""); err == nil {
		t.Fatal("a zone without SOA was accepted")
	}
	if _, err := ParseZone(strings.NewReader("$ORIGIN x.\n@ SOA a. b. 1 2 3 4 5\nwww A ::1\n"), ""); err == nil {
		t.Fatal("an IPv6 address in an A record was accepted")
	}
	if _, err := ParseZone(strings.NewReader("$ORIGIN x.\n@ SOA a. b. 1 2 3 4 5\nwww.y. A 1.2.3.4\n"), ""); err == nil {
		t.Fatal("a record outside the zone was accepted")
	}
}

func TestAuthoritativeAnswers(t *testing.T) {
	zoo := labZone(t, "zoo.zone")
	test := labZone(t, "test.zone")
	cases := []struct {
		z      *Zone
		name   string
		t      uint16
		rcode  int
		aa     bool
		ans    int
		auth   uint16 // type expected in the authority section, 0 for none
		addLen int
	}{
		{zoo, "www.zoo.test.", TypeA, RcodeSuccess, true, 1, 0, 0},
		{zoo, "WWW.Zoo.Test.", TypeA, RcodeSuccess, true, 1, 0, 0},              // names are case insensitive
		{zoo, "penguins.zoo.test.", TypeA, RcodeSuccess, true, 2, 0, 0},         // CNAME followed inside the zone
		{zoo, "penguins.zoo.test.", TypeCNAME, RcodeSuccess, true, 1, 0, 0},     // the CNAME itself
		{zoo, "lion.zoo.test.", TypeA, RcodeSuccess, true, 1, 0, 0},             // CNAME out of the zone: stop
		{zoo, "nothing.zoo.test.", TypeA, RcodeNXDomain, true, 0, TypeSOA, 0},   // NXDOMAIN with SOA
		{zoo, "www.zoo.test.", TypeMX, RcodeSuccess, true, 0, TypeSOA, 0},       // NODATA
		{zoo, "reptiles.zoo.test.", TypeA, RcodeSuccess, true, 0, TypeSOA, 0},   // empty non-terminal
		{zoo, "zoo.test.", TypeMX, RcodeSuccess, true, 1, 0, 1},                 // MX with the mail host's address
		{zoo, "loop1.zoo.test.", TypeA, RcodeServFail, false, 2, 0, 0},          // CNAME loop
		{test, "www.zoo.test.", TypeA, RcodeSuccess, false, 0, TypeNS, 1},       // referral with glue
		{test, "parrot.aviary.test.", TypeA, RcodeSuccess, false, 0, TypeNS, 0}, // referral, glue lives elsewhere
	}
	for _, c := range cases {
		rc, aa, ans, auth, add := c.z.Answer(Question{c.name, c.t, ClassIN})
		if rc != c.rcode || aa != c.aa || len(ans) != c.ans || len(add) != c.addLen {
			t.Errorf("%s %s: rcode %s aa %v answers %d additional %d", c.name, TypeString(c.t), RcodeString(rc), aa, len(ans), len(add))
		}
		if c.auth != 0 && (len(auth) == 0 || auth[0].Type != c.auth) {
			t.Errorf("%s %s: authority %v", c.name, TypeString(c.t), auth)
		}
		if c.auth == TypeSOA && auth[0].TTL != 60 {
			t.Errorf("negative TTL %d, want the SOA minimum 60", auth[0].TTL)
		}
	}
}

func TestServerTruncatesAndTCPCarriesTheWholeAnswer(t *testing.T) {
	s := &Server{Zones: []*Zone{labZone(t, "zoo.zone")}}
	if err := s.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := s.udp[0].LocalAddr().String()
	q := &Message{Header: Header{ID: 7}, Questions: []Question{{"big.zoo.test.", TypeTXT, ClassIN}}}
	wire, _ := q.Pack()
	c, _ := net.Dial("udp", addr)
	defer c.Close()
	c.Write(wire)
	buf := make([]byte, 4096)
	c.SetDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := Unpack(buf[:n])
	if !r.TC || len(r.Answers) != 0 || n > 512 {
		t.Fatalf("UDP answer of %d bytes, TC=%v", n, r.TC)
	}
	full, err := ExchangeTCP(addr, q, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Answers) != 6 {
		t.Fatalf("TCP gave %d TXT records", len(full.Answers))
	}
	// And Exchange does the TCP retry by itself.
	m, err := Exchange(addr, Question{"big.zoo.test.", TypeTXT, ClassIN}, false, 2*time.Second)
	if err != nil || len(m.Answers) != 6 {
		t.Fatalf("Exchange: %v, %d answers", err, len(m.Answers))
	}
}

func TestServerAnswersGarbageWithFormErrAndIgnoresAnswers(t *testing.T) {
	s := &Server{Zones: []*Zone{labZone(t, "zoo.zone")}}
	out := s.Handle([]byte{0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'x'}, 512)
	m, err := Unpack(out)
	if err != nil || m.Rcode != RcodeFormErr || m.ID != 0xABCD {
		t.Fatalf("got %v %v", m, err)
	}
	ans := &Message{Header: Header{ID: 1, QR: true}, Questions: []Question{{"www.zoo.test.", TypeA, ClassIN}}}
	b, _ := ans.Pack()
	if s.Handle(b, 512) != nil {
		t.Fatal("the server answered an answer")
	}
	other := &Message{Header: Header{ID: 2}, Questions: []Question{{"example.com.", TypeA, ClassIN}}}
	b, _ = other.Pack()
	m, _ = Unpack(s.Handle(b, 512))
	if m.Rcode != RcodeRefused {
		t.Fatalf("a name outside every zone got %s, want REFUSED", RcodeString(m.Rcode))
	}
}

// ---------------------------------------------------------------- resolver

const testPort = 15353

// startLab starts the lab servers on 127.53.1.x:15353, so the tests need no root rights
// and do not collide with a running lab on port 53.
func startLab(t *testing.T) *Resolver {
	t.Helper()
	layout := map[string][]string{
		"127.53.1.1": {"root.zone", "lab.zone"},
		"127.53.1.2": {"test.zone"},
		"127.53.1.3": {"zoo.zone"},
		"127.53.1.4": {"zoo.zone", "aviary.zone"},
	}
	for ip, files := range layout {
		var zs []*Zone
		for _, f := range files {
			z := labZone(t, f)
			zs = append(zs, rewriteLab(z))
		}
		s := &Server{Zones: zs}
		if err := s.Start(netip.AddrPortFrom(netip.MustParseAddr(ip), testPort).String()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
	}
	r := NewResolver([]netip.AddrPort{netip.MustParseAddrPort("127.53.1.1:15353")})
	r.Port = testPort
	return r
}

// rewriteLab moves the lab's addresses from 127.53.0.x to 127.53.1.x.
func rewriteLab(z *Zone) *Zone {
	out := NewZone(z.Origin)
	for _, n := range z.Names() {
		for _, rs := range z.records[n] {
			for _, r := range rs {
				if a, ok := r.Data.(A); ok && strings.HasPrefix(a.Addr.String(), "127.53.0.") {
					b := a.Addr.As4()
					b[2] = 1
					r.Data = A{netip.AddrFrom4(b)}
				}
				out.Add(r)
			}
		}
	}
	return out
}

func TestResolverWalksFromTheRoot(t *testing.T) {
	r := startLab(t)
	var steps []TraceStep
	r.Trace = func(s TraceStep) { steps = append(steps, s) }
	res, err := r.Resolve(Question{"www.zoo.test.", TypeA, ClassIN})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Answers) != 1 || res.Answers[0].Data.(A).Addr.String() != "192.0.2.80" {
		t.Fatalf("answers %v", res.Answers)
	}
	want := []string{"127.53.1.1:15353", "127.53.1.2:15353", "127.53.1.3:15353"}
	if len(steps) != 3 {
		t.Fatalf("%d steps: %+v", len(steps), steps)
	}
	for i, s := range steps {
		if s.Server.String() != want[i] {
			t.Errorf("step %d asked %s, want %s", i, s.Server, want[i])
		}
	}
	// The second question for the same name is answered from the cache, with no query at all.
	before := r.Stats().Upstream
	if _, err := r.Resolve(Question{"www.zoo.test.", TypeA, ClassIN}); err != nil {
		t.Fatal(err)
	}
	if r.Stats().Upstream != before {
		t.Fatal("the cached answer was asked for again")
	}
	// A sibling name starts at the zoo server, which the cache already knows.
	steps = nil
	r.Resolve(Question{"mail.zoo.test.", TypeA, ClassIN})
	if len(steps) != 1 || steps[0].Zone != "zoo.test." {
		t.Fatalf("sibling took %+v", steps)
	}
}

func TestResolverFollowsCNAMEIntoAGluelessZone(t *testing.T) {
	r := startLab(t)
	res, err := r.Resolve(Question{"lion.zoo.test.", TypeA, ClassIN})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Answers) != 2 || res.Answers[1].Data.(A).Addr.String() != "192.0.2.66" {
		t.Fatalf("%v", res.Answers)
	}
}

func TestResolverNegativeAnswersAreCached(t *testing.T) {
	r := startLab(t)
	res, err := r.Resolve(Question{"nothing.zoo.test.", TypeA, ClassIN})
	if err != nil || res.Rcode != RcodeNXDomain {
		t.Fatalf("%v %v", res, err)
	}
	before := r.Stats().Upstream
	res, _ = r.Resolve(Question{"nothing.zoo.test.", TypeA, ClassIN})
	if res.Rcode != RcodeNXDomain || r.Stats().Upstream != before || r.Stats().NegativeHits != 1 {
		t.Fatalf("second NXDOMAIN was not served from the cache: %+v", r.Stats())
	}
	res, _ = r.Resolve(Question{"www.zoo.test.", TypeMX, ClassIN})
	if res.Rcode != RcodeSuccess || len(res.Answers) != 0 || len(res.Authority) != 1 {
		t.Fatalf("NODATA: %+v", res)
	}
}

func TestCacheEntriesExpireWithTheirTTL(t *testing.T) {
	r := startLab(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	r.Resolve(Question{"www.zoo.test.", TypeA, ClassIN})
	now = now.Add(200 * time.Second)
	res, _ := r.Resolve(Question{"www.zoo.test.", TypeA, ClassIN})
	if res.Answers[0].TTL != 100 {
		t.Fatalf("TTL after 200 of 300 seconds is %d, want 100", res.Answers[0].TTL)
	}
	before := r.Stats().Upstream
	now = now.Add(101 * time.Second)
	r.Resolve(Question{"www.zoo.test.", TypeA, ClassIN})
	if r.Stats().Upstream == before {
		t.Fatal("an expired record was still served")
	}
}

// A server that answers for its zone but slips in records for a name it does not serve.
func TestResolverDropsRecordsOutsideTheServersZone(t *testing.T) {
	r := startLab(t)
	evil := &Message{}
	_ = evil
	pc, err := net.ListenPacket("udp", "127.53.1.9:15353")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, _ := Unpack(buf[:n])
			resp := &Message{Header: Header{ID: q.ID, QR: true, AA: true}, Questions: q.Questions}
			resp.Answers = []RR{{q.Questions[0].Name, TypeA, ClassIN, 300, A{netip.MustParseAddr("192.0.2.99")}}}
			// The poison: an address for www.zoo.test., which this server has no right to give.
			resp.Additional = []RR{{"www.zoo.test.", TypeA, ClassIN, 86400, A{netip.MustParseAddr("203.0.113.66")}}}
			b, _ := resp.Pack()
			pc.WriteTo(b, from)
		}
	}()
	// Make the resolver believe 127.53.1.9 serves evil.test.
	r.store([]RR{{"evil.test.", TypeNS, ClassIN, 300, NS{"ns.evil.test."}},
		{"ns.evil.test.", TypeA, ClassIN, 300, A{netip.MustParseAddr("127.53.1.9")}}})
	res, err := r.Resolve(Question{"x.evil.test.", TypeA, ClassIN})
	if err != nil || res.Answers[0].Data.(A).Addr.String() != "192.0.2.99" {
		t.Fatalf("%v %v", res, err)
	}
	if r.Stats().Rejected == 0 {
		t.Fatal("the extra record was not counted as rejected")
	}
	res, _ = r.Resolve(Question{"www.zoo.test.", TypeA, ClassIN})
	if got := res.Answers[0].Data.(A).Addr.String(); got != "192.0.2.80" {
		t.Fatalf("www.zoo.test. resolved to %s: the cache was poisoned", got)
	}
}

// Answers with the wrong ID are ignored; the real answer that follows is taken.
func TestExchangeIgnoresAnswersWithTheWrongID(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var forged atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		n, from, _ := pc.ReadFrom(buf)
		q, _ := Unpack(buf[:n])
		for i := 0; i < 5; i++ {
			bad := &Message{Header: Header{ID: q.ID + 1 + uint16(i), QR: true}, Questions: q.Questions,
				Answers: []RR{{q.Questions[0].Name, TypeA, ClassIN, 1, A{netip.MustParseAddr("203.0.113.1")}}}}
			b, _ := bad.Pack()
			pc.WriteTo(b, from)
			forged.Add(1)
		}
		good := &Message{Header: Header{ID: q.ID, QR: true}, Questions: q.Questions,
			Answers: []RR{{q.Questions[0].Name, TypeA, ClassIN, 1, A{netip.MustParseAddr("192.0.2.1")}}}}
		b, _ := good.Pack()
		pc.WriteTo(b, from)
	}()
	m, err := Exchange(pc.LocalAddr().String(), Question{"a.test.", TypeA, ClassIN}, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Answers[0].Data.(A).Addr.String(); got != "192.0.2.1" || forged.Load() != 5 {
		t.Fatalf("took %s after %d forged answers", got, forged.Load())
	}
}

func TestRecursiveServerAnswersClients(t *testing.T) {
	r := startLab(t)
	s := &Server{Resolver: r}
	if err := s.Start("127.53.1.10:15353"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := Exchange("127.53.1.10:15353", Question{"owl.aviary.test.", TypeA, ClassIN}, true, 3*time.Second)
	if err != nil || !m.RA || len(m.Answers) != 1 {
		t.Fatalf("%v %v", m, err)
	}
	m, _ = Exchange("127.53.1.10:15353", Question{"loop1.zoo.test.", TypeA, ClassIN}, true, 3*time.Second)
	if m.Rcode != RcodeServFail {
		t.Fatalf("a CNAME loop gave %s", RcodeString(m.Rcode))
	}
}
