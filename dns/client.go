package dns

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// RandomID gives a query ID from the operating system's random source.
func RandomID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return binary.BigEndian.Uint16(b[:])
}

// Exchange sends one question to server (host:port) and waits for the matching answer.
// It uses UDP from a fresh random port and repeats over TCP when the answer is truncated.
// Answers with the wrong ID or the wrong question are ignored, not accepted.
func Exchange(server string, q Question, rd bool, timeout time.Duration) (*Message, error) {
	m := &Message{Header: Header{ID: RandomID(), RD: rd}, Questions: []Question{q}}
	m.Additional = []RR{NewOPT(1232)}
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	conn, err := net.Dial("udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	conn.SetDeadline(deadline)
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		resp, err := Unpack(buf[:n])
		if err != nil || !matches(m, resp) {
			continue // not our answer: keep waiting until the deadline
		}
		if resp.TC {
			return ExchangeTCP(server, m, timeout)
		}
		return resp, nil
	}
}

func matches(q, r *Message) bool {
	if !r.QR || r.ID != q.ID || len(r.Questions) != 1 {
		return false
	}
	a, b := q.Questions[0], r.Questions[0]
	return CanonicalName(a.Name) == CanonicalName(b.Name) && a.Type == b.Type && a.Class == b.Class
}

// ExchangeTCP sends a message over TCP with the two-byte length prefix (RFC 1035 4.2.2).
func ExchangeTCP(server string, m *Message, timeout time.Duration) (*Message, error) {
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", server, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	out := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	if _, err := conn.Write(append(out, wire...)); err != nil {
		return nil, err
	}
	resp, err := ReadTCPMessage(conn)
	if err != nil {
		return nil, err
	}
	if !matches(m, resp) {
		return nil, errors.New("dns: TCP answer does not match the question")
	}
	return resp, nil
}

// ReadTCPMessage reads one length-prefixed message.
func ReadTCPMessage(r io.Reader) (*Message, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(l[:])
	if n < 12 {
		return nil, fmt.Errorf("dns: TCP message of %d bytes", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return Unpack(b)
}
