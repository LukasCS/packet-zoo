// zoodns is the DNS server of Packet Zoo: authoritative for zone files, and a
// recursive resolver that walks down from the root servers on its own.
//
//	zoodns serve   -listen 127.53.0.3:53 -zone lab/zones/zoo.zone [-zone ...]
//	zoodns serve   -listen 127.53.0.10:53 -recursive -roots 127.53.0.1
//	zoodns lab     [-dir lab/zones]            start the whole lab in one process
//	zoodns resolve [-roots 127.53.0.1] [-trace] NAME [TYPE]
//	zoodns bench   -server 127.53.0.3:53 -name www.zoo.test. [-n 50000] [-c 16]
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/LukasCS/packet-zoo/dns"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "lab":
		err = lab(os.Args[2:])
	case "resolve":
		err = resolve(os.Args[2:])
	case "bench":
		err = bench(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zoodns:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: zoodns serve|lab|resolve|bench [flags]  (see the README)")
	os.Exit(2)
}

func loadZones(paths []string) ([]*dns.Zone, error) {
	var zs []*dns.Zone
	for _, p := range paths {
		z, err := dns.LoadZoneFile(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		zs = append(zs, z)
	}
	return zs, nil
}

func waitForSignal() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:5353", "address and port for UDP and TCP")
	var zones multi
	fs.Var(&zones, "zone", "zone file to serve (repeat for more)")
	recursive := fs.Bool("recursive", false, "answer other names by resolving them from the root")
	roots := fs.String("roots", "", "comma separated root server addresses (needed with -recursive)")
	fs.Parse(args)
	zs, err := loadZones(zones)
	if err != nil {
		return err
	}
	s := &dns.Server{Zones: zs}
	if *recursive {
		rs, err := dns.ParseRoots(strings.Split(*roots, ","))
		if err != nil || len(rs) == 0 {
			return fmt.Errorf("-recursive needs -roots: %v", err)
		}
		s.Resolver = dns.NewResolver(rs)
	}
	if err := s.Start(*listen); err != nil {
		return err
	}
	for _, z := range zs {
		fmt.Printf("serving %s on %s\n", z.Origin, *listen)
	}
	if s.Resolver != nil {
		fmt.Printf("resolving recursively on %s\n", *listen)
	}
	waitForSignal()
	s.Close()
	return nil
}

// The lab: five servers on loopback addresses, like a tiny copy of the internet's DNS.
var labLayout = []struct {
	addr  string
	files []string
	what  string
}{
	{"127.53.0.1:53", []string{"root.zone", "lab.zone"}, "root server (a.root.lab.)"},
	{"127.53.0.2:53", []string{"test.zone"}, "test. TLD server (ns1.nic.test.)"},
	{"127.53.0.3:53", []string{"zoo.zone"}, "zoo.test. server (ns1.zoo.test.)"},
	{"127.53.0.4:53", []string{"zoo.zone", "aviary.zone"}, "zoo.test. and aviary.test. server (ns.zoo.test.)"},
}

func lab(args []string) error {
	fs := flag.NewFlagSet("lab", flag.ExitOnError)
	dir := fs.String("dir", "lab/zones", "folder with the lab's zone files")
	port := fs.Int("port", 53, "port for every lab server (53 needs root; any port works for the lab)")
	fs.Parse(args)
	resolverAddr := fmt.Sprintf("127.53.0.10:%d", *port)
	var servers []*dns.Server
	for _, l := range labLayout {
		var paths []string
		for _, f := range l.files {
			paths = append(paths, filepath.Join(*dir, f))
		}
		zs, err := loadZones(paths)
		if err != nil {
			return err
		}
		s := &dns.Server{Zones: zs}
		addr := strings.Replace(l.addr, ":53", fmt.Sprintf(":%d", *port), 1)
		if err := s.Start(addr); err != nil {
			return fmt.Errorf("%s: %w", addr, err)
		}
		servers = append(servers, s)
		fmt.Printf("%-16s %s\n", addr, l.what)
	}
	res := dns.NewResolver([]netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.53.0.1"), uint16(*port))})
	res.Port = uint16(*port)
	rs := &dns.Server{Resolver: res}
	if err := rs.Start(resolverAddr); err != nil {
		return err
	}
	servers = append(servers, rs)
	fmt.Printf("%-16s recursive resolver, starts at the root 127.53.0.1\n", resolverAddr)
	fmt.Println("lab ready")
	waitForSignal()
	for _, s := range servers {
		s.Close()
	}
	return nil
}

func resolve(args []string) error {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	roots := fs.String("roots", "127.53.0.1", "comma separated root server addresses")
	trace := fs.Bool("trace", false, "print every query of the walk")
	port := fs.Int("port", 53, "port of the name servers found on the way")
	fs.Parse(args)
	if fs.NArg() < 1 {
		return fmt.Errorf("resolve needs a name")
	}
	t := dns.TypeA
	if fs.NArg() > 1 {
		var ok bool
		if t, ok = dns.ParseType(fs.Arg(1)); !ok {
			return fmt.Errorf("unknown type %s", fs.Arg(1))
		}
	}
	rs, err := dns.ParseRoots(strings.Split(*roots, ","))
	if err != nil {
		return err
	}
	r := dns.NewResolver(rs)
	r.Port = uint16(*port)
	if *trace {
		r.Trace = func(s dns.TraceStep) {
			fmt.Printf("%s%-17s %-14s %s %s -> %s (%.1f ms)\n", strings.Repeat("  ", s.Depth), s.Server, s.Zone,
				s.Q.Name, dns.TypeString(s.Q.Type), s.Result, float64(s.Took.Microseconds())/1000)
		}
	}
	res, err := r.Resolve(dns.Question{Name: fs.Arg(0), Type: t, Class: dns.ClassIN})
	if err != nil {
		return err
	}
	fmt.Println(";; status:", dns.RcodeString(res.Rcode))
	for _, rr := range res.Answers {
		fmt.Println(rr)
	}
	for _, rr := range res.Authority {
		fmt.Println(";", rr)
	}
	st := r.Stats()
	fmt.Printf(";; %d queries sent\n", st.Upstream)
	return nil
}

func bench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	server := fs.String("server", "127.53.0.3:53", "server to ask")
	name := fs.String("name", "www.zoo.test.", "name to ask for")
	n := fs.Int("n", 50000, "number of queries")
	c := fs.Int("c", 16, "queries in flight at the same time")
	rd := fs.Bool("rd", false, "set the recursion desired flag")
	fs.Parse(args)
	var next, fails atomic.Int64
	lat := make([]time.Duration, *n)
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next.Add(1) - 1
				if i >= int64(*n) {
					return
				}
				t0 := time.Now()
				m, err := dns.Exchange(*server, dns.Question{Name: *name, Type: dns.TypeA, Class: dns.ClassIN}, *rd, 2*time.Second)
				lat[i] = time.Since(t0)
				if err != nil || len(m.Answers) == 0 {
					fails.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	took := time.Since(start)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	fmt.Printf("queries %d, failed %d, in %.2f s: %.0f answers per second, median %.3f ms, 99th percentile %.3f ms\n",
		*n, fails.Load(), took.Seconds(), float64(*n)/took.Seconds(),
		float64(lat[len(lat)/2].Microseconds())/1000, float64(lat[len(lat)*99/100].Microseconds())/1000)
	if fails.Load() > 0 {
		return fmt.Errorf("%d queries failed", fails.Load())
	}
	return nil
}
