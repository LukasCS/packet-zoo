// hops traces the route to a host and can put each router on the map.
//
//	hops [-json route.json] [-geo dbip-city-ipv4.mmdb] [-n] [-max 30] HOST
//	hops place  -geo dbip-city-ipv4.mmdb route.json [out.json]   add places to a saved route
//	hops locate -geo dbip-city-ipv4.mmdb [IP ...]                 one JSON line per address (stdin if none)
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/LukasCS/packet-zoo/geo"
	"github.com/LukasCS/packet-zoo/trace"
)

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "place" {
		err = place(os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "locate" {
		err = locate(os.Args[2:])
	} else {
		err = run(os.Args[1:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hops:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("hops", flag.ExitOnError)
	out := fs.String("json", "", "write the route as JSON to this file (the map page reads it)")
	geoPath := fs.String("geo", "", "DB-IP or MaxMind city database (.mmdb) to place the hops")
	noNames := fs.Bool("n", false, "do not look up router names")
	max := fs.Int("max", 30, "largest TTL to try")
	probes := fs.Int("q", 3, "probes per TTL")
	wait := fs.Duration("w", time.Second, "how long to wait for each answer")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: hops [flags] HOST")
	}
	r, err := trace.Run(fs.Arg(0), trace.Options{MaxHops: *max, Probes: *probes, Wait: *wait, NoNames: *noNames})
	if err != nil {
		return err
	}
	if *geoPath != "" {
		db, err := geo.Open(*geoPath)
		if err != nil {
			return err
		}
		trace.Locate(r, db)
	}
	printRoute(r)
	if *out != "" {
		return writeJSON(*out, r)
	}
	return nil
}

func printRoute(r *trace.Route) {
	fmt.Printf("route to %s (%s), %s\n", r.Target, r.TargetIP, r.Method)
	for _, h := range r.Hops {
		if h.Addr == "" {
			fmt.Printf("%3d  *\n", h.TTL)
			continue
		}
		var rtts []string
		for _, t := range h.RTTms {
			rtts = append(rtts, fmt.Sprintf("%.3f ms", t))
		}
		name := h.Addr
		if h.Name != "" {
			name = fmt.Sprintf("%s (%s)", h.Name, h.Addr)
		}
		where := ""
		if h.Place != nil {
			where = fmt.Sprintf("  [%s, %s]", h.Place.City, h.Place.Country)
		}
		fmt.Printf("%3d  %-40s %s%s", h.TTL, name, strings.Join(rtts, "  "), where)
		if h.Note != "" {
			fmt.Printf("  (%s)", h.Note)
		}
		fmt.Println()
	}
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func place(args []string) error {
	fs := flag.NewFlagSet("place", flag.ExitOnError)
	geoPath := fs.String("geo", "", "city database (.mmdb)")
	fs.Parse(args)
	if fs.NArg() < 1 || *geoPath == "" {
		return fmt.Errorf("usage: hops place -geo DB route.json [out.json]")
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var r trace.Route
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	db, err := geo.Open(*geoPath)
	if err != nil {
		return err
	}
	n := trace.Locate(&r, db)
	fmt.Printf("placed %d of %d hops\n", n, len(r.Hops))
	dst := fs.Arg(0)
	if fs.NArg() > 1 {
		dst = fs.Arg(1)
	}
	return writeJSON(dst, &r)
}

func locate(args []string) error {
	fs := flag.NewFlagSet("locate", flag.ExitOnError)
	geoPath := fs.String("geo", "", "city database (.mmdb)")
	fs.Parse(args)
	db, err := geo.Open(*geoPath)
	if err != nil {
		return err
	}
	ips := fs.Args()
	if len(ips) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" {
				ips = append(ips, s)
			}
		}
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	enc := json.NewEncoder(w)
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return err
		}
		rec, _, err := db.Lookup(a)
		if err != nil {
			return err
		}
		enc.Encode(map[string]any{"ip": s, "record": rec})
	}
	return nil
}
