package dns

// Answer builds the authoritative reply of zone z to question q, following RFC 1034
// section 4.3.2: referrals below a cut, CNAME chains inside the zone, NODATA and
// NXDOMAIN with the SOA in the authority section, and glue in the additional section.
func (z *Zone) Answer(q Question) (rcode int, aa bool, ans, auth, add []RR) {
	name := CanonicalName(q.Name)
	seen := map[string]bool{}
	aa = true
	for {
		if seen[name] {
			return RcodeServFail, false, ans, nil, nil // CNAME loop inside the zone
		}
		seen[name] = true

		// 1. Is there a zone cut (NS records below the origin) at or above this name?
		if cut, ns := z.closestCut(name); cut != "" {
			if len(ans) > 0 {
				// A CNAME led into a delegated part: give what we have, the resolver goes on.
				return RcodeSuccess, true, ans, nil, nil
			}
			auth = ns
			add = z.glueFor(ns)
			return RcodeSuccess, false, nil, auth, add
		}

		types := z.records[name]
		if types == nil {
			if !z.nameExists(name) {
				if len(ans) > 0 {
					// The CNAME target inside this zone does not exist.
					return RcodeNXDomain, aa, ans, []RR{z.negativeSOA()}, nil
				}
				return RcodeNXDomain, aa, nil, []RR{z.negativeSOA()}, nil
			}
			return RcodeSuccess, aa, ans, []RR{z.negativeSOA()}, nil // empty non-terminal
		}
		if q.Type == TypeANY {
			for _, rs := range types {
				ans = append(ans, rs...)
			}
			return RcodeSuccess, aa, ans, nil, nil
		}
		if rs, ok := types[q.Type]; ok {
			ans = append(ans, rs...)
			add = z.additionalFor(rs)
			if q.Type == TypeNS && name == z.Origin {
				add = z.glueFor(rs)
			}
			return RcodeSuccess, aa, ans, nil, add
		}
		if c, ok := types[TypeCNAME]; ok && q.Type != TypeCNAME {
			ans = append(ans, c[0])
			target := c[0].Data.(CNAME).Target
			if !IsSubdomain(target, z.Origin) {
				return RcodeSuccess, aa, ans, nil, nil
			}
			name = target
			continue
		}
		return RcodeSuccess, aa, ans, []RR{z.negativeSOA()}, nil // NODATA
	}
}

// closestCut finds NS records at a name strictly below the origin that is the name
// itself or one of its parents.
func (z *Zone) closestCut(name string) (string, []RR) {
	// Walk from the top of the zone down, so the highest cut wins.
	labels := Labels(name)
	originLabels := len(Labels(z.Origin))
	for i := len(labels) - originLabels - 1; i >= 0; i-- {
		n := CanonicalName(joinLabels(labels[i:]))
		if ns := z.records[n][TypeNS]; len(ns) > 0 {
			return n, ns
		}
	}
	return "", nil
}

func joinLabels(l []string) string {
	s := ""
	for i, x := range l {
		if i > 0 {
			s += "."
		}
		s += x
	}
	return s + "."
}

// glueFor returns address records for the name servers that lie inside this zone.
func (z *Zone) glueFor(ns []RR) []RR {
	var out []RR
	for _, r := range ns {
		h := r.Data.(NS).Host
		if !IsSubdomain(h, z.Origin) {
			continue
		}
		out = append(out, z.records[h][TypeA]...)
		out = append(out, z.records[h][TypeAAAA]...)
	}
	return out
}

func (z *Zone) additionalFor(rs []RR) []RR {
	var out []RR
	for _, r := range rs {
		var h string
		switch d := r.Data.(type) {
		case MX:
			h = d.Host
		default:
			continue
		}
		if c, _ := z.closestCut(h); c != "" || !IsSubdomain(h, z.Origin) {
			continue
		}
		out = append(out, z.records[h][TypeA]...)
		out = append(out, z.records[h][TypeAAAA]...)
	}
	return out
}

// negativeSOA is the SOA put in the authority section of a negative answer. Its TTL is
// the smaller of its own TTL and the minimum field (RFC 2308 section 5).
func (z *Zone) negativeSOA() RR {
	r := z.SOA
	if m := r.Data.(SOA).Minimum; m < r.TTL {
		r.TTL = m
	}
	return r
}
