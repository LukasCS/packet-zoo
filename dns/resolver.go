package dns

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Resolver answers any question by walking down from the root servers itself
// (iterative resolution, RFC 1034 section 5.3.3) and keeps what it learns in a cache.
type Resolver struct {
	Roots   []netip.AddrPort // addresses of the root servers to start from
	Timeout time.Duration    // per query to one server
	Now     func() time.Time // clock, replaceable in tests
	Port    uint16           // port of the name servers found on the way (53 unless a test changes it)

	// Trace, if set, is told about every query the resolver sends.
	Trace func(step TraceStep)

	mu    sync.Mutex
	cache map[cacheKey]cacheEntry
	stats Stats
}

// Stats counts what the resolver did.
type Stats struct {
	Questions    int // questions answered by Resolve
	CacheHits    int // records served from the cache
	Upstream     int // queries sent to other servers
	Rejected     int // records thrown away because the server had no right to them
	NegativeHits int // answers served from the negative cache
}

// TraceStep describes one query of the walk.
type TraceStep struct {
	Depth  int
	Server netip.AddrPort
	Zone   string // the zone the resolver believes this server serves
	Q      Question
	Result string // "referral to x.", "answer", "NXDOMAIN", "no data", "error: ..."
	Took   time.Duration
}

type cacheKey struct {
	name string
	t    uint16
}

type cacheEntry struct {
	rrs      []RR
	negative int // 0 for records, RcodeNXDomain or -1 (no data) for a negative entry
	soa      RR
	expires  time.Time
}

// ErrServFail is returned when no server gave a usable answer.
var ErrServFail = errors.New("dns: no server could answer")

// Result is what Resolve found.
type Result struct {
	Rcode     int
	Answers   []RR
	Authority []RR // the SOA for negative answers
}

const maxSteps = 40

// NewResolver makes a resolver that starts at the given root servers.
func NewResolver(roots []netip.AddrPort) *Resolver {
	return &Resolver{Roots: roots, Timeout: 2 * time.Second, Now: time.Now, Port: 53, cache: map[cacheKey]cacheEntry{}}
}

// Stats returns a copy of the counters.
func (r *Resolver) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// Resolve answers one question.
func (r *Resolver) Resolve(q Question) (Result, error) {
	r.mu.Lock()
	r.stats.Questions++
	r.mu.Unlock()
	budget := maxSteps
	return r.resolve(CanonicalName(q.Name), q.Type, 0, &budget)
}

func (r *Resolver) resolve(name string, t uint16, depth int, budget *int) (Result, error) {
	if depth > 8 {
		return Result{}, errors.New("dns: too many CNAME or name server lookups inside one another")
	}
	var chain []RR
	for hop := 0; hop < 10; hop++ {
		// From the cache: the records themselves, a negative entry, or a CNAME to follow.
		if rrs, ok := r.cached(name, t); ok {
			return Result{Rcode: RcodeSuccess, Answers: append(chain, rrs...)}, nil
		}
		if e, ok := r.cachedNegative(name, t); ok {
			r.mu.Lock()
			r.stats.NegativeHits++
			r.mu.Unlock()
			rc := RcodeSuccess
			if e.negative == RcodeNXDomain {
				rc = RcodeNXDomain
			}
			return Result{Rcode: rc, Answers: chain, Authority: []RR{e.soa}}, nil
		}
		if t != TypeCNAME {
			if c, ok := r.cached(name, TypeCNAME); ok {
				chain = append(chain, c...)
				name = c[0].Data.(CNAME).Target
				continue
			}
		}
		res, err := r.walk(name, t, depth, budget)
		if err != nil {
			return Result{}, err
		}
		if res.Rcode != RcodeSuccess || len(res.Answers) == 0 {
			res.Answers = append(chain, res.Answers...)
			return res, nil
		}
		// Did the answer end in the wanted type, or only in a CNAME we still must follow?
		last := res.Answers[len(res.Answers)-1]
		if last.Type == t || t == TypeCNAME || t == TypeANY {
			res.Answers = append(chain, res.Answers...)
			return res, nil
		}
		if last.Type != TypeCNAME {
			return Result{}, fmt.Errorf("dns: answer for %s ended in a %s record", name, TypeString(last.Type))
		}
		chain = append(chain, res.Answers...)
		name = last.Data.(CNAME).Target
	}
	return Result{}, errors.New("dns: CNAME chain too long")
}

type server struct {
	addr netip.AddrPort
	host string // the name server's own name, if known
}

// walk asks servers from the closest known zone downwards until one answers.
func (r *Resolver) walk(name string, t uint16, depth int, budget *int) (Result, error) {
	zone, servers := r.closestServers(name, depth, budget)
	q := Question{Name: name, Type: t, Class: ClassIN}
	for {
		var resp *Message
		var used server
		var lastErr error
		rand.Shuffle(len(servers), func(i, j int) { servers[i], servers[j] = servers[j], servers[i] })
		for _, s := range servers {
			if *budget <= 0 {
				return Result{}, errors.New("dns: gave up after too many queries")
			}
			*budget--
			start := r.Now()
			m, err := Exchange(s.addr.String(), q, false, r.Timeout)
			r.mu.Lock()
			r.stats.Upstream++
			r.mu.Unlock()
			step := TraceStep{Depth: depth, Server: s.addr, Zone: zone, Q: q, Took: time.Since(start)}
			if err != nil {
				lastErr = err
				step.Result = "error: " + err.Error()
				r.trace(step)
				continue
			}
			if m.Rcode != RcodeSuccess && m.Rcode != RcodeNXDomain {
				lastErr = fmt.Errorf("server %s answered %s", s.addr, RcodeString(m.Rcode))
				step.Result = RcodeString(m.Rcode)
				r.trace(step)
				continue
			}
			resp, used = m, s
			step.Result = describe(m, zone)
			r.trace(step)
			break
		}
		if resp == nil {
			if lastErr == nil {
				lastErr = ErrServFail
			}
			return Result{Rcode: RcodeServFail}, lastErr
		}
		_ = used

		// Answer section: keep only records inside the zone this server serves.
		answers := r.inBailiwick(resp.Answers, zone)
		var mine []RR
		want := name
		for _, rr := range answers {
			if rr.Name == want && (rr.Type == t || t == TypeANY || rr.Type == TypeCNAME) {
				mine = append(mine, rr)
				if rr.Type == TypeCNAME && t != TypeCNAME {
					want = rr.Data.(CNAME).Target
				}
			}
		}
		if len(mine) > 0 {
			// Extra records next to an answer are not used; those outside the zone are counted.
			r.inBailiwick(resp.Additional, zone)
			r.store(mine)
			return Result{Rcode: RcodeSuccess, Answers: mine}, nil
		}

		soa := findSOA(resp.Authority, zone)
		if resp.Rcode == RcodeNXDomain {
			r.storeNegative(name, t, RcodeNXDomain, soa)
			return Result{Rcode: RcodeNXDomain, Authority: soaList(soa)}, nil
		}

		// A referral: NS records for a zone below the current one and above the name.
		child, ns := referral(resp.Authority, zone, name)
		if child == "" {
			if soa.Data != nil || resp.AA {
				r.storeNegative(name, t, -1, soa)
				return Result{Rcode: RcodeSuccess, Authority: soaList(soa)}, nil
			}
			return Result{Rcode: RcodeServFail}, fmt.Errorf("dns: server for %s gave neither an answer nor a referral", zone)
		}
		r.store(ns)
		glue := r.inBailiwick(resp.Additional, child)
		r.store(addressRecords(glue))
		zone = child
		servers = r.serversFor(ns, glue, depth, budget)
		if len(servers) == 0 {
			return Result{Rcode: RcodeServFail}, fmt.Errorf("dns: could not find an address for any name server of %s", child)
		}
	}
}

func describe(m *Message, zone string) string {
	switch {
	case len(m.Answers) > 0:
		return fmt.Sprintf("answer (%d records)", len(m.Answers))
	case m.Rcode == RcodeNXDomain:
		return "NXDOMAIN"
	}
	if c, _ := referral(m.Authority, zone, ""); c != "" {
		return "referral to " + c
	}
	return "no data"
}

// referral finds NS records in the authority section for a zone that lies below the
// zone being asked and (if name is given) contains the name.
func referral(auth []RR, zone, name string) (string, []RR) {
	child := ""
	var ns []RR
	for _, rr := range auth {
		if rr.Type != TypeNS || rr.Name == zone || !IsSubdomain(rr.Name, zone) {
			continue
		}
		if name != "" && !IsSubdomain(name, rr.Name) {
			continue
		}
		if child == "" {
			child = rr.Name
		}
		if rr.Name == child {
			ns = append(ns, rr)
		}
	}
	return child, ns
}

func findSOA(auth []RR, zone string) RR {
	for _, rr := range auth {
		if rr.Type == TypeSOA && IsSubdomain(rr.Name, zone) {
			return rr
		}
	}
	return RR{}
}

func soaList(soa RR) []RR {
	if soa.Data == nil {
		return nil
	}
	return []RR{soa}
}

func addressRecords(rrs []RR) []RR {
	var out []RR
	for _, rr := range rrs {
		if rr.Type == TypeA || rr.Type == TypeAAAA {
			out = append(out, rr)
		}
	}
	return out
}

// inBailiwick drops records a server has no right to give: everything outside the zone
// it serves. This is the main defence against cache poisoning by extra records.
func (r *Resolver) inBailiwick(rrs []RR, zone string) []RR {
	var out []RR
	for _, rr := range rrs {
		if rr.Type == TypeOPT {
			continue
		}
		if IsSubdomain(rr.Name, zone) {
			out = append(out, rr)
		} else {
			r.mu.Lock()
			r.stats.Rejected++
			r.mu.Unlock()
		}
	}
	return out
}

// serversFor turns NS records into addresses: from glue, from the cache, or by
// resolving the name server's name from the root again (a "glueless" delegation).
func (r *Resolver) serversFor(ns []RR, glue []RR, depth int, budget *int) []server {
	var out []server
	var missing []string
	for _, rr := range ns {
		h := rr.Data.(NS).Host
		found := false
		for _, g := range glue {
			if g.Name == h && g.Type == TypeA {
				out = append(out, server{netip.AddrPortFrom(g.Data.(A).Addr, r.Port), h})
				found = true
			}
		}
		if !found {
			if rrs, ok := r.cached(h, TypeA); ok {
				for _, a := range rrs {
					out = append(out, server{netip.AddrPortFrom(a.Data.(A).Addr, r.Port), h})
				}
				found = true
			}
		}
		if !found {
			missing = append(missing, h)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, h := range missing {
		res, err := r.resolve(h, TypeA, depth+1, budget)
		if err != nil {
			continue
		}
		for _, a := range res.Answers {
			if a.Type == TypeA && a.Name == CanonicalName(lastTarget(res.Answers, h)) {
				out = append(out, server{netip.AddrPortFrom(a.Data.(A).Addr, r.Port), h})
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

func lastTarget(chain []RR, start string) string {
	name := start
	for _, rr := range chain {
		if rr.Type == TypeCNAME && rr.Name == name {
			name = rr.Data.(CNAME).Target
		}
	}
	return name
}

// closestServers starts the walk at the deepest zone whose name servers are cached.
func (r *Resolver) closestServers(name string, depth int, budget *int) (string, []server) {
	for n := name; ; n = Parent(n) {
		if ns, ok := r.cached(n, TypeNS); ok {
			var glue []RR
			for _, rr := range ns {
				if a, ok := r.cached(rr.Data.(NS).Host, TypeA); ok {
					glue = append(glue, a...)
				}
			}
			if len(glue) > 0 {
				return n, r.serversFor(ns, glue, depth, budget)
			}
		}
		if n == "." {
			break
		}
	}
	roots := make([]server, len(r.Roots))
	for i, a := range r.Roots {
		roots[i] = server{addr: a}
	}
	return ".", roots
}

func (r *Resolver) trace(s TraceStep) {
	if r.Trace != nil {
		r.Trace(s)
	}
}

// ---------------------------------------------------------------- cache

func (r *Resolver) store(rrs []RR) {
	if len(rrs) == 0 {
		return
	}
	now := r.Now()
	groups := map[cacheKey][]RR{}
	for _, rr := range rrs {
		k := cacheKey{rr.Name, rr.Type}
		groups[k] = append(groups[k], rr)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, g := range groups {
		ttl := g[0].TTL
		for _, rr := range g {
			if rr.TTL < ttl {
				ttl = rr.TTL
			}
		}
		r.cache[k] = cacheEntry{rrs: g, expires: now.Add(time.Duration(ttl) * time.Second)}
	}
}

func (r *Resolver) storeNegative(name string, t uint16, kind int, soa RR) {
	ttl := uint32(60)
	if soa.Data != nil {
		ttl = soa.TTL
		if m := soa.Data.(SOA).Minimum; m < ttl {
			ttl = m
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache[cacheKey{name, t}] = cacheEntry{negative: kind, soa: soa, expires: r.Now().Add(time.Duration(ttl) * time.Second)}
}

// cached returns live records with their TTL counted down to what is left.
func (r *Resolver) cached(name string, t uint16) ([]RR, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.cache[cacheKey{name, t}]
	now := r.Now()
	if !ok || e.negative != 0 || !now.Before(e.expires) {
		return nil, false
	}
	left := uint32(e.expires.Sub(now) / time.Second)
	out := make([]RR, len(e.rrs))
	for i, rr := range e.rrs {
		rr.TTL = left
		out[i] = rr
	}
	r.stats.CacheHits++
	return out, true
}

func (r *Resolver) cachedNegative(name string, t uint16) (cacheEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.cache[cacheKey{name, t}]
	if !ok || e.negative == 0 || !r.Now().Before(e.expires) {
		return cacheEntry{}, false
	}
	if e.negative == RcodeNXDomain {
		return e, true
	}
	return e, true
}

// ParseRoots reads "ip" or "ip:port" strings.
func ParseRoots(list []string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, s := range list {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, ap)
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			host, port, err2 := net.SplitHostPort(s)
			if err2 != nil {
				return nil, err
			}
			a, err = netip.ParseAddr(host)
			if err != nil {
				return nil, err
			}
			p, _ := strconv.Atoi(port)
			out = append(out, netip.AddrPortFrom(a, uint16(p)))
			continue
		}
		out = append(out, netip.AddrPortFrom(a, 53))
	}
	return out, nil
}
