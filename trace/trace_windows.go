//go:build windows

package trace

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

// On Windows the trace uses IcmpSendEcho from iphlpapi.dll, the same call tracert.exe
// uses. It sends ICMP echo requests with a small TTL and needs no administrator rights.
const method = "ICMP echo with IcmpSendEcho (Windows)"

var (
	iphlpapi        = syscall.NewLazyDLL("iphlpapi.dll")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
)

// ipOptionInformation is IP_OPTION_INFORMATION from ipexport.h.
type ipOptionInformation struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

// icmpEchoReply is ICMP_ECHO_REPLY from ipexport.h.
type icmpEchoReply struct {
	Address       uint32 // the address bytes in network order
	Status        uint32
	RoundTripTime uint32 // milliseconds
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

const (
	ipSuccess           = 0
	ipDestNetUnreach    = 11002
	ipDestHostUnreach   = 11003
	ipTTLExpiredTransit = 11013
)

func probeTTL(target netip.Addr, ttl int, o Options) []probeResult {
	out := make([]probeResult, o.Probes)
	h, _, _ := icmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return out
	}
	defer icmpCloseHandle.Call(h)
	a := target.As4()
	dest := binary.LittleEndian.Uint32(a[:]) // in memory the bytes stay in network order
	payload := []byte("packet-zoo hops probe...........")
	reply := make([]byte, int(unsafe.Sizeof(icmpEchoReply{}))+len(payload)+64)
	for i := 0; i < o.Probes; i++ {
		opt := ipOptionInformation{TTL: uint8(ttl)}
		start := time.Now()
		n, _, errno := icmpSendEcho.Call(h, uintptr(dest),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
			uintptr(unsafe.Pointer(&opt)),
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)),
			uintptr(o.Wait.Milliseconds()))
		rtt := time.Since(start)
		r := (*icmpEchoReply)(unsafe.Pointer(&reply[0]))
		status := r.Status
		if n == 0 {
			// Some Windows versions return 0 for "TTL expired" but still fill the reply.
			if e, ok := errno.(syscall.Errno); !ok || uint32(e) != ipTTLExpiredTransit {
				continue
			}
			status = ipTTLExpiredTransit
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], r.Address)
		res := probeResult{from: netip.AddrFrom4(b), rtt: rtt, ok: true}
		switch status {
		case ipSuccess:
			res.reached = true
		case ipTTLExpiredTransit:
		case ipDestNetUnreach, ipDestHostUnreach:
			res.unreachable = 1
		default:
			continue
		}
		out[i] = res
	}
	return out
}
