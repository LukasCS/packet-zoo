//go:build !linux && !windows

package trace

import "net/netip"

const method = "not available on this system"

func probeTTL(target netip.Addr, ttl int, o Options) []probeResult {
	return make([]probeResult, o.Probes)
}
