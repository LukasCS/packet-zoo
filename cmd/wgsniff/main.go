// wgsniff reads a packet capture (pcap, as tcpdump -w writes it) of WireGuard traffic,
// names every WireGuard message, and opens the handshake initiation with the
// responder's private key to show what is inside.
//
//	wgsniff -pcap under.pcap -responder-private KEY -initiator-public KEY [-look PacketZoo] [-json report.json]
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/LukasCS/packet-zoo/wgproto"
)

type packet struct {
	at      time.Time
	src     string
	dst     string
	payload []byte
}

// readPcap reads the classic pcap format with Ethernet frames, IPv4 and UDP only.
func readPcap(r io.Reader) ([]packet, error) {
	var gh [24]byte
	if _, err := io.ReadFull(r, gh[:]); err != nil {
		return nil, err
	}
	var bo binary.ByteOrder = binary.LittleEndian
	nano := false
	switch binary.LittleEndian.Uint32(gh[:4]) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		nano = true
	default:
		bo = binary.BigEndian
		switch binary.BigEndian.Uint32(gh[:4]) {
		case 0xa1b2c3d4:
		case 0xa1b23c4d:
			nano = true
		default:
			return nil, errors.New("not a pcap file")
		}
	}
	if link := bo.Uint32(gh[20:24]); link != 1 {
		return nil, fmt.Errorf("link type %d: only Ethernet captures are read", link)
	}
	var out []packet
	for {
		var rh [16]byte
		if _, err := io.ReadFull(r, rh[:]); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		sec, frac, capLen := bo.Uint32(rh[0:4]), bo.Uint32(rh[4:8]), bo.Uint32(rh[8:12])
		if capLen > 1<<18 {
			return nil, errors.New("record too large")
		}
		data := make([]byte, capLen)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, err
		}
		ns := int64(frac) * 1000
		if nano {
			ns = int64(frac)
		}
		at := time.Unix(int64(sec), ns).UTC()
		if len(data) < 14+20+8 || binary.BigEndian.Uint16(data[12:14]) != 0x0800 {
			continue
		}
		ip := data[14:]
		ihl := int(ip[0]&0x0F) * 4
		if ip[0]>>4 != 4 || ip[9] != 17 || len(ip) < ihl+8 {
			continue
		}
		udp := ip[ihl:]
		ulen := int(binary.BigEndian.Uint16(udp[4:6]))
		if ulen < 8 || ulen > len(udp) {
			continue
		}
		src := fmt.Sprintf("%d.%d.%d.%d:%d", ip[12], ip[13], ip[14], ip[15], binary.BigEndian.Uint16(udp[0:2]))
		dst := fmt.Sprintf("%d.%d.%d.%d:%d", ip[16], ip[17], ip[18], ip[19], binary.BigEndian.Uint16(udp[2:4]))
		out = append(out, packet{at, src, dst, udp[8:ulen]})
	}
}

type report struct {
	Packets            int            `json:"udp_packets"`
	Kinds              map[string]int `json:"messages_by_kind"`
	InitiationBytes    int            `json:"initiation_bytes,omitempty"`
	ResponseBytes      int            `json:"response_bytes,omitempty"`
	InitiatorStaticOK  bool           `json:"initiator_static_key_matches"`
	InitiationMAC1OK   bool           `json:"initiation_mac1_ok"`
	ResponseMAC1OK     bool           `json:"response_mac1_ok"`
	TimestampSkewMs    float64        `json:"timestamp_minus_capture_time_ms"`
	IndexesMatch       bool           `json:"response_answers_initiation_index"`
	PlaintextSeen      int            `json:"packets_containing_the_plain_text"`
	TransportOverhead  int            `json:"transport_header_and_tag_bytes"`
	CountersIncreasing bool           `json:"counters_increase_per_direction"`
}

func main() {
	pcapPath := flag.String("pcap", "", "capture of the outer (underlay) traffic")
	respPriv := flag.String("responder-private", "", "private key of the side that received the initiation (base64)")
	initPub := flag.String("initiator-public", "", "public key of the side that started the handshake (base64)")
	look := flag.String("look", "", "text to search for in every captured packet (the ping pattern)")
	jsonOut := flag.String("json", "", "write the report as JSON")
	flag.Parse()
	f, err := os.Open(*pcapPath)
	if err != nil {
		fail(err)
	}
	pkts, err := readPcap(f)
	f.Close()
	if err != nil {
		fail(err)
	}
	rp, err := base64.StdEncoding.DecodeString(*respPriv)
	if err != nil {
		fail(err)
	}
	ip, err := base64.StdEncoding.DecodeString(*initPub)
	if err != nil {
		fail(err)
	}
	rep := report{Packets: len(pkts), Kinds: map[string]int{}, CountersIncreasing: true}
	var initIndex uint32
	last := map[string]uint64{}
	for _, p := range pkts {
		k := wgproto.Kind(p.payload)
		rep.Kinds[k]++
		if *look != "" && bytes.Contains(p.payload, []byte(*look)) {
			rep.PlaintextSeen++
		}
		switch k {
		case "handshake initiation":
			rep.InitiationBytes = len(p.payload)
			in, err := wgproto.OpenInitiation(p.payload, rp)
			if err != nil {
				fmt.Println("initiation:", err)
				continue
			}
			initIndex = in.SenderIndex
			rep.InitiationMAC1OK = in.MAC1OK
			rep.InitiatorStaticOK = bytes.Equal(in.InitiatorStatic[:], ip)
			rep.TimestampSkewMs = float64(in.Timestamp.Sub(p.at).Microseconds()) / 1000
			fmt.Printf("%s  %s -> %s  handshake initiation, %d bytes\n", p.at.Format("15:04:05.000000"), p.src, p.dst, len(p.payload))
			fmt.Printf("    sender index %08x, mac1 %v\n", in.SenderIndex, okWord(in.MAC1OK))
			fmt.Printf("    decrypted static key of the initiator: %s (%s)\n",
				base64.StdEncoding.EncodeToString(in.InitiatorStatic[:]), okWord(rep.InitiatorStaticOK))
			fmt.Printf("    decrypted timestamp %s, %.3f ms from the capture time\n", in.Timestamp.Format(time.RFC3339Nano), rep.TimestampSkewMs)
		case "handshake response":
			rep.ResponseBytes = len(p.payload)
			r, err := wgproto.ReadResponse(p.payload, ip)
			if err != nil {
				continue
			}
			rep.ResponseMAC1OK = r.MAC1OK
			rep.IndexesMatch = r.ReceiverIndex == initIndex
			fmt.Printf("%s  %s -> %s  handshake response, %d bytes, answers index %08x, mac1 %v\n",
				p.at.Format("15:04:05.000000"), p.src, p.dst, len(p.payload), r.ReceiverIndex, okWord(r.MAC1OK))
		case "transport data", "keepalive":
			t, _ := wgproto.ReadTransport(p.payload)
			key := p.src + ">" + p.dst
			if prev, ok := last[key]; ok && t.Counter <= prev {
				rep.CountersIncreasing = false
			}
			last[key] = t.Counter
			rep.TransportOverhead = 16 + 16
			fmt.Printf("%s  %s -> %s  %s, counter %d, %d encrypted bytes\n",
				p.at.Format("15:04:05.000000"), p.src, p.dst, k, t.Counter, t.Encrypted)
		}
	}
	fmt.Printf("%d UDP packets; %d contained the text %q\n", rep.Packets, rep.PlaintextSeen, *look)
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			fail(err)
		}
	}
	if !rep.InitiatorStaticOK || !rep.InitiationMAC1OK || !rep.ResponseMAC1OK || !rep.IndexesMatch || rep.PlaintextSeen > 0 {
		os.Exit(1)
	}
}

func okWord(b bool) string {
	if b {
		return "correct"
	}
	return "WRONG"
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "wgsniff:", err)
	os.Exit(1)
}
