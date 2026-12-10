package wgproto

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open("testdata/handshake.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "#") || l == "" {
			continue
		}
		k, v, _ := strings.Cut(l, " ")
		m[k] = v
	}
	return m
}

func b64(t *testing.T, s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hx(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOpensACapturedInitiation(t *testing.T) {
	f := fixture(t)
	msg := hx(t, f["initiation"])
	if Kind(msg) != "handshake initiation" {
		t.Fatal(Kind(msg))
	}
	in, err := OpenInitiation(msg, b64(t, f["responder_private"]))
	if err != nil {
		t.Fatal(err)
	}
	if !in.MAC1OK {
		t.Error("mac1 did not check")
	}
	if !bytes.Equal(in.InitiatorStatic[:], b64(t, f["initiator_public"])) {
		t.Error("the decrypted static key is not the initiator's public key")
	}
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	if in.Timestamp.Before(day) || in.Timestamp.After(day.Add(48*time.Hour)) {
		t.Errorf("timestamp %s is not from the day of the capture", in.Timestamp)
	}
	// wireguard-go rounds the nanoseconds down to a multiple of 2^24 so the timestamp
	// does not leak fine timing; the decrypted value must show that.
	if in.Timestamp.Nanosecond()%(1<<24) != 0 {
		t.Errorf("nanoseconds %d are not a multiple of 2^24", in.Timestamp.Nanosecond())
	}
}

func TestWrongKeyAndChangedBytesFail(t *testing.T) {
	f := fixture(t)
	msg := hx(t, f["initiation"])
	other := make([]byte, 32)
	other[0] = 1
	if _, err := OpenInitiation(msg, other); err == nil {
		t.Fatal("a wrong private key opened the initiation")
	}
	for _, i := range []int{10, 50, 100} { // in the ephemeral key, the static key, the timestamp
		bad := append([]byte(nil), msg...)
		bad[i] ^= 1
		if in, err := OpenInitiation(bad, b64(t, f["responder_private"])); err == nil && in.MAC1OK {
			t.Fatalf("a changed byte %d still opened and checked", i)
		}
	}
}

func TestResponseAnswersTheInitiation(t *testing.T) {
	f := fixture(t)
	in, _ := OpenInitiation(hx(t, f["initiation"]), b64(t, f["responder_private"]))
	r, err := ReadResponse(hx(t, f["response"]), b64(t, f["initiator_public"]))
	if err != nil {
		t.Fatal(err)
	}
	if !r.MAC1OK || r.ReceiverIndex != in.SenderIndex {
		t.Fatalf("mac1 %v, receiver index %08x, initiation sender index %08x", r.MAC1OK, r.ReceiverIndex, in.SenderIndex)
	}
}
