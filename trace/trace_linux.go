//go:build linux

package trace

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// On Linux the trace needs no special rights: it sends ordinary UDP packets and turns on
// IP_RECVERR, which makes the kernel hand the ICMP answers ("time exceeded", "port
// unreachable") of the routers to this socket's error queue.
const method = "UDP probes, ICMP answers read with IP_RECVERR (Linux)"

func probeTTL(target netip.Addr, ttl int, o Options) []probeResult {
	out := make([]probeResult, o.Probes)
	var wg sync.WaitGroup
	for i := 0; i < o.Probes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			port := o.Port + (ttl-1)*o.Probes + i
			out[i] = probeOnce(target, ttl, port, o.Wait)
		}(i)
	}
	wg.Wait()
	return out
}

func probeOnce(target netip.Addr, ttl, port int, wait time.Duration) probeResult {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return probeResult{}
	}
	defer unix.Close(fd)
	if unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl) != nil ||
		unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1) != nil {
		return probeResult{}
	}
	sa := &unix.SockaddrInet4{Port: port, Addr: target.As4()}
	if err := unix.Connect(fd, sa); err != nil {
		return probeResult{}
	}
	payload := make([]byte, 32)
	copy(payload, "packet-zoo hops probe")
	start := time.Now()
	if _, err := unix.Write(fd, payload); err != nil {
		return probeResult{}
	}
	deadline := start.Add(wait)
	buf := make([]byte, 512)
	oob := make([]byte, 512)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return probeResult{}
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLERR | unix.POLLIN}}
		n, err := unix.Poll(fds, int(left.Milliseconds())+1)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return probeResult{}
		}
		rtt := time.Since(start)
		_, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
		if err != nil {
			// An ordinary answer from the target (a UDP service on that port) also means "reached".
			if m, _, _, from, err2 := unix.Recvmsg(fd, buf, nil, unix.MSG_DONTWAIT); err2 == nil && m >= 0 {
				if s, ok := from.(*unix.SockaddrInet4); ok {
					return probeResult{from: netip.AddrFrom4(s.Addr), rtt: rtt, reached: true, ok: true}
				}
			}
			continue
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if m.Header.Level != unix.IPPROTO_IP || m.Header.Type != unix.IP_RECVERR {
				continue
			}
			if r, ok := parseExtendedErr(m.Data); ok {
				r.rtt = rtt
				return r
			}
		}
	}
}

// parseExtendedErr reads struct sock_extended_err and the address of the router after it.
//
//	u32 ee_errno; u8 ee_origin, ee_type, ee_code, ee_pad; u32 ee_info; u32 ee_data;
//	struct sockaddr_in offender;
func parseExtendedErr(b []byte) (probeResult, bool) {
	if len(b) < 16+8 {
		return probeResult{}, false
	}
	origin, icmpType, icmpCode := b[4], b[5], b[6]
	if origin != unix.SO_EE_ORIGIN_ICMP {
		return probeResult{}, false
	}
	off := b[16:]
	if binary.LittleEndian.Uint16(off[0:2]) != unix.AF_INET {
		return probeResult{}, false
	}
	from := netip.AddrFrom4([4]byte(off[4:8]))
	r := probeResult{from: from, ok: true}
	switch {
	case icmpType == 11: // time exceeded in transit: a router on the way
	case icmpType == 3 && icmpCode == 3: // port unreachable: the target itself
		r.reached = true
	case icmpType == 3: // another "unreachable" (no route, filtered): the route ends at this router
		r.unreachable = int(icmpCode) + 1
	default:
		return probeResult{}, false
	}
	return r, true
}
