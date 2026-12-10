// Package wgproto reads WireGuard messages and repeats the responder's side of the
// handshake by hand, from the protocol description in the WireGuard paper
// (Donenfeld, "WireGuard: Next Generation Kernel Network Tunnel", section 5).
// It does not share code with the WireGuard implementation that made the packets, so
// a successful decryption shows that this reading of the protocol is right.
package wgproto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// Message types (the first byte; the next three are zero).
const (
	TypeInitiation = 1
	TypeResponse   = 2
	TypeCookie     = 3
	TypeTransport  = 4

	SizeInitiation = 148
	SizeResponse   = 92
	SizeCookie     = 64
	MinTransport   = 32 // header 16 + an empty packet's 16-byte tag (a keepalive)
)

const (
	construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	labelMAC1    = "mac1----"
	tai64nBase   = uint64(0x400000000000000a) // TAI64 label 2^62 plus 10 seconds (TAI minus UTC in 1972)
)

// Kind names a message type.
func Kind(b []byte) string {
	if len(b) < 4 {
		return "too short"
	}
	switch {
	case b[0] == TypeInitiation && len(b) == SizeInitiation:
		return "handshake initiation"
	case b[0] == TypeResponse && len(b) == SizeResponse:
		return "handshake response"
	case b[0] == TypeCookie && len(b) == SizeCookie:
		return "cookie reply"
	case b[0] == TypeTransport && len(b) >= MinTransport:
		if len(b) == MinTransport {
			return "keepalive"
		}
		return "transport data"
	}
	return "not WireGuard"
}

func hashOf(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func newBlake() hash.Hash { h, _ := blake2s.New256(nil); return h }

func hmacOf(key []byte, parts ...[]byte) [32]byte {
	m := hmac.New(newBlake, key)
	for _, p := range parts {
		m.Write(p)
	}
	var out [32]byte
	m.Sum(out[:0])
	return out
}

// kdf2 is HKDF with HMAC-BLAKE2s, giving two keys.
func kdf2(key [32]byte, input []byte) (t1, t2 [32]byte) {
	t0 := hmacOf(key[:], input)
	t1 = hmacOf(t0[:], []byte{1})
	t2 = hmacOf(t0[:], t1[:], []byte{2})
	return
}

func kdf1(key [32]byte, input []byte) [32]byte {
	t, _ := kdf2(key, input)
	return t
}

// MAC1 is the keyed BLAKE2s-128 of the message up to mac1, with a key derived from the
// receiver's public key. Anyone who knows the receiver's public key can check it.
func MAC1(msg []byte, receiverPublic []byte) ([16]byte, error) {
	var out [16]byte
	n := len(msg) - 32
	if n < 0 {
		return out, errors.New("message too short for mac1")
	}
	key := hashOf([]byte(labelMAC1), receiverPublic)
	h, err := blake2s.New128(key[:])
	if err != nil {
		return out, err
	}
	h.Write(msg[:n])
	h.Sum(out[:0])
	return out, nil
}

// Initiation is what the responder learns from a handshake initiation.
type Initiation struct {
	SenderIndex     uint32
	Ephemeral       [32]byte
	InitiatorStatic [32]byte  // decrypted
	Timestamp       time.Time // decrypted TAI64N timestamp
	MAC1OK          bool
}

// OpenInitiation decrypts a handshake initiation with the responder's private key.
func OpenInitiation(msg []byte, responderPrivate []byte) (*Initiation, error) {
	if len(msg) != SizeInitiation || msg[0] != TypeInitiation {
		return nil, errors.New("not a handshake initiation")
	}
	priv, err := ecdh.X25519().NewPrivateKey(responderPrivate)
	if err != nil {
		return nil, err
	}
	spubR := priv.PublicKey().Bytes()
	out := &Initiation{SenderIndex: binary.LittleEndian.Uint32(msg[4:8])}
	copy(out.Ephemeral[:], msg[8:40])
	encStatic := msg[40:88]
	encTime := msg[88:116]

	mac, err := MAC1(msg, spubR)
	if err != nil {
		return nil, err
	}
	out.MAC1OK = hmac.Equal(mac[:], msg[116:132])

	// Chaining key C and hash H, as both sides start them.
	c := hashOf([]byte(construction))
	h := hashOf(c[:], []byte(identifier))
	h = hashOf(h[:], spubR)
	// The initiator's ephemeral key.
	c = kdf1(c, out.Ephemeral[:])
	h = hashOf(h[:], out.Ephemeral[:])
	ephem, err := ecdh.X25519().NewPublicKey(out.Ephemeral[:])
	if err != nil {
		return nil, err
	}
	es, err := priv.ECDH(ephem)
	if err != nil {
		return nil, err
	}
	var k [32]byte
	c, k = kdf2(c, es)
	static, err := aeadOpen(k, encStatic, h[:])
	if err != nil {
		return nil, fmt.Errorf("the static key does not decrypt (wrong responder key?): %w", err)
	}
	copy(out.InitiatorStatic[:], static)
	h = hashOf(h[:], encStatic)
	initPub, err := ecdh.X25519().NewPublicKey(static)
	if err != nil {
		return nil, err
	}
	ss, err := priv.ECDH(initPub)
	if err != nil {
		return nil, err
	}
	c, k = kdf2(c, ss)
	ts, err := aeadOpen(k, encTime, h[:])
	if err != nil {
		return nil, fmt.Errorf("the timestamp does not decrypt: %w", err)
	}
	secs := binary.BigEndian.Uint64(ts[0:8]) - tai64nBase
	nanos := binary.BigEndian.Uint32(ts[8:12])
	out.Timestamp = time.Unix(int64(secs), int64(nanos)).UTC()
	_ = c
	return out, nil
}

func aeadOpen(key [32]byte, ct, ad []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize) // counter 0
	return a.Open(nil, nonce, ct, ad)
}

// Response holds the clear fields of a handshake response.
type Response struct {
	SenderIndex, ReceiverIndex uint32
	MAC1OK                     bool
}

// ReadResponse checks a handshake response against the initiator's public key.
func ReadResponse(msg []byte, initiatorPublic []byte) (*Response, error) {
	if len(msg) != SizeResponse || msg[0] != TypeResponse {
		return nil, errors.New("not a handshake response")
	}
	mac, err := MAC1(msg, initiatorPublic)
	if err != nil {
		return nil, err
	}
	return &Response{
		SenderIndex:   binary.LittleEndian.Uint32(msg[4:8]),
		ReceiverIndex: binary.LittleEndian.Uint32(msg[8:12]),
		MAC1OK:        hmac.Equal(mac[:], msg[60:76]),
	}, nil
}

// Transport holds the clear header of a data message.
type Transport struct {
	ReceiverIndex uint32
	Counter       uint64
	Encrypted     int // bytes of ciphertext including the 16-byte tag
}

// ReadTransport reads the header of a transport data message.
func ReadTransport(msg []byte) (*Transport, error) {
	if len(msg) < MinTransport || msg[0] != TypeTransport {
		return nil, errors.New("not a transport message")
	}
	return &Transport{
		ReceiverIndex: binary.LittleEndian.Uint32(msg[4:8]),
		Counter:       binary.LittleEndian.Uint64(msg[8:16]),
		Encrypted:     len(msg) - 16,
	}, nil
}
