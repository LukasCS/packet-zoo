// Package trace finds the routers between this computer and a target, the way
// traceroute does: send packets whose time to live (TTL) is 1, 2, 3 ... and record which
// router answers "time exceeded" for each one.
package trace

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/LukasCS/packet-zoo/geo"
)

// Hop is one TTL step of the route.
type Hop struct {
	TTL     int        `json:"ttl"`
	Addr    string     `json:"addr,omitempty"` // empty when no router answered
	Name    string     `json:"name,omitempty"` // reverse DNS name, if any
	RTTms   []float64  `json:"rtt_ms"`         // one entry per answered probe
	Reached bool       `json:"reached,omitempty"`
	Note    string     `json:"note,omitempty"`
	Place   *geo.Place `json:"place,omitempty"`
}

// Route is the result of one trace.
type Route struct {
	Target   string    `json:"target"`
	TargetIP string    `json:"target_ip"`
	Method   string    `json:"method"`
	Started  time.Time `json:"started"`
	Hops     []Hop     `json:"hops"`
	Note     string    `json:"note,omitempty"`
}

// Options control a trace.
type Options struct {
	MaxHops int           // stop after this TTL (default 30)
	Probes  int           // probes per TTL (default 3)
	Wait    time.Duration // how long to wait for an answer to one probe (default 1 s)
	Port    int           // first UDP port for the Linux method (default 33434, as traceroute)
	NoNames bool          // skip reverse DNS
}

func (o *Options) fill() {
	if o.MaxHops == 0 {
		o.MaxHops = 30
	}
	if o.Probes == 0 {
		o.Probes = 3
	}
	if o.Wait == 0 {
		o.Wait = time.Second
	}
	if o.Port == 0 {
		o.Port = 33434
	}
}

// probeResult is what one probe found.
type probeResult struct {
	from    netip.Addr
	rtt     time.Duration
	reached bool // the target itself answered
	ok      bool
	// unreachable is 1 + the ICMP code when a router said "destination unreachable"
	// for a reason other than a closed port, 0 otherwise.
	unreachable int
}

// Run traces the route to target (a name or an address).
func Run(target string, o Options) (*Route, error) {
	o.fill()
	ip, err := resolveTarget(target)
	if err != nil {
		return nil, err
	}
	r := &Route{Target: target, TargetIP: ip.String(), Method: method, Started: time.Now().UTC()}
	for ttl := 1; ttl <= o.MaxHops; ttl++ {
		res := probeTTL(ip, ttl, o)
		h := Hop{TTL: ttl, RTTms: []float64{}}
		for _, p := range res {
			if !p.ok {
				continue
			}
			if h.Addr == "" {
				h.Addr = p.from.String()
			}
			h.RTTms = append(h.RTTms, float64(p.rtt.Microseconds())/1000)
			if p.reached {
				h.Reached = true
			}
			if p.unreachable > 0 {
				h.Note = fmt.Sprintf("destination unreachable, ICMP code %d", p.unreachable-1)
			}
		}
		r.Hops = append(r.Hops, h)
		if h.Reached || h.Note != "" {
			break
		}
	}
	if !o.NoNames {
		addNames(r)
	}
	return r, nil
}

func resolveTarget(target string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(target); err == nil {
		return a.Unmap(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", target)
	if err != nil {
		return netip.Addr{}, err
	}
	return ips[0].Unmap(), nil
}

func addNames(r *Route) {
	for i := range r.Hops {
		if r.Hops[i].Addr == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		names, err := net.DefaultResolver.LookupAddr(ctx, r.Hops[i].Addr)
		cancel()
		if err == nil && len(names) > 0 {
			r.Hops[i].Name = names[0]
		}
	}
}

// Locate puts a place on every hop the database knows.
func Locate(r *Route, db *geo.DB) int {
	n := 0
	for i := range r.Hops {
		a, err := netip.ParseAddr(r.Hops[i].Addr)
		if err != nil {
			continue
		}
		if p, ok := db.Locate(a); ok {
			r.Hops[i].Place = &p
			n++
		}
	}
	return n
}
