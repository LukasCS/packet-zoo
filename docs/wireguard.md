# WireGuard, read from the wire

This write-up follows one WireGuard tunnel from the first packet to the last, using a capture made in the lab
of this repository (`lab/wg-lab.sh`). Every number below comes from that capture or from running the lab;
where a number comes from the protocol description instead, it says so.

## The lab

Two Linux network namespaces, `pz-wg-a` (10.93.0.1) and `pz-wg-b` (10.93.0.2), are joined by a virtual cable
(a veth pair). Each runs one WireGuard peer. The kernel of the build machine has no WireGuard module, so the
peers are `cmd/wgpeer`, a small program around the user-space implementation `wireguard-go`; it creates a TUN
interface `wg0` and is configured through WireGuard's text configuration protocol. Inside the tunnel, A is
10.200.0.1 and B is 10.200.0.2. A knows B's address; B only knows A's public key and waits.

tcpdump records the cable (`pzwg-a`), which is all that someone between the two machines could see. Then A
sends 20 pings through the tunnel, each filled with the text "PacketZoo", and 20 pings over the cable.
`cmd/wgsniff` reads the capture with its own pcap reader and its own WireGuard code (`wgproto/`), which shares
nothing with wireguard-go.

## What the cable carried

| Messages | Count | Size on the wire (UDP payload) |
|---|---|---|
| Handshake initiation (type 1) | 1 | 148 bytes |
| Handshake response (type 2) | 1 | 92 bytes |
| Transport data (type 4) | 40 | 128 bytes each |

42 UDP packets in total, all between port 51820 on both sides. **0 of 42 contained the text "PacketZoo"**,
although every one of the 40 data packets carried it inside.

## The handshake: one round trip

WireGuard's handshake is the Noise protocol pattern `IKpsk2`: the initiator already knows the responder's
static public key (the "K"), and sends its own static key encrypted in the first message (the "I").
So one message each way is enough.

The initiation is 148 bytes:

| Bytes | Field | Readable by an observer? |
|---|---|---|
| 0-3 | type 1 and three zero bytes | yes |
| 4-7 | sender index, a random number that names this session | yes |
| 8-39 | ephemeral public key, new for every handshake | yes, but it is only a fresh random key |
| 40-87 | initiator's static public key, encrypted (32 bytes + 16 bytes tag) | no |
| 88-115 | timestamp, encrypted (12 bytes + 16 bytes tag) | no |
| 116-131 | mac1 | it can be checked with the responder's public key |
| 132-147 | mac2 | zero unless the responder is under load and sent a cookie |

With B's private key, `wgsniff` repeats B's side of the handshake step by step: start the chaining key and
hash from the protocol name and identifier, mix in B's public key and A's ephemeral key, do Diffie-Hellman
between B's private key and the ephemeral key, derive a key with HKDF (HMAC over BLAKE2s), and open the
encrypted static key with ChaCha20-Poly1305. The result in the lab was exactly A's public key. A second
Diffie-Hellman, between B's private key and A's now known static key, gives the key for the timestamp.

The timestamp is in TAI64N format (seconds since 1970 plus 2^62 plus 10, then nanoseconds). It decrypted to
the time of the capture, a few milliseconds earlier than the packet's capture time. The nanoseconds are always
a multiple of 2^24 (about 16.8 ms): wireguard-go rounds them down on purpose (`tai64n.go`, `whitenerMask`),
so the timestamp does not give away the exact moment and the speed of the sender's clock. The unit test
`TestOpensACapturedInitiation` checks this on the captured packet.

The timestamp is the replay defence: B keeps the newest timestamp it has seen from A and ignores any
initiation that is not newer. Someone who records the initiation and sends it again gets nothing.

mac1 is a keyed BLAKE2s-128 over the first 116 bytes, with a key made from B's *public* key. Anyone can
compute it who knows whom they are talking to. Its job, as the protocol description gives it, is cheap filtering: a server drops packets with a
wrong mac1 before doing any expensive elliptic curve work, and does not answer them at all. A port scan
therefore sees nothing on a WireGuard port.

The response is 92 bytes: type 2, B's own sender index, the receiver index (A's sender index, which matched in
the lab), B's ephemeral key, an empty encrypted payload (16 bytes, only the tag, which proves B could do all the
Diffie-Hellman steps), mac1 and mac2. After it, both sides derive the same two transport keys, one per
direction.

## Data packets

A ping of 56 data bytes is an IPv4 packet of 84 bytes (20 IP header, 8 ICMP header, 56 data). On the cable it
became 128 bytes of UDP payload:

- 16 bytes of header: type 4, three zero bytes, the receiver's index, and an 8-byte counter;
- the 84 bytes padded with zeros to a multiple of 16, so 96 bytes, which hides the exact length a little;
- 16 bytes of Poly1305 tag.

`wgsniff` reported 112 encrypted bytes per packet (96 + 16) and a counter that went up by one per packet in
each direction, starting at 0. The counter is the nonce of ChaCha20-Poly1305 and also the replay defence for
data: the receiver keeps a window of recently seen counters and drops repeats.

## What the tunnel costs

| Path | 20 pings, average round trip | min | max |
|---|---|---|---|
| Over the cable | 0.042 ms | 0.019 ms | 0.052 ms |
| Through WireGuard | 0.757 ms | 0.529 ms | 2.133 ms |

These numbers are from one run on a 4-core cloud machine, and they measure user-space WireGuard: every packet
goes from the kernel to the wireguard-go process and back twice. The kernel module avoids those trips, so this
lab says nothing about how fast kernel WireGuard is. The slowest ping, 2.13 ms, was the first one, which also
waited for the handshake.

## What an observer still learns

The capture shows that A and B talk, when, how much, and on which UDP port. Packet sizes are rounded to 16
bytes, not hidden. The sender and receiver indexes stay the same for the life of a session (WireGuard starts a
new handshake after two minutes, according to the protocol description), so packets of one session can be grouped. The static public keys
never appear in clear text, so the observer cannot tell *which* keys are talking unless they know B's public
key and try it, as mac1 allows.

## Check it yourself

```sh
sudo lab/wg-lab.sh out/wg     # builds the lab, pings, captures, and runs wgsniff
go test ./wgproto/            # opens the handshake saved in wgproto/testdata/
```
