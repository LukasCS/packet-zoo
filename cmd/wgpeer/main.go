//go:build linux

// wgpeer runs one WireGuard peer in user space (the wireguard-go library on a TUN
// device), so the WireGuard lab works on kernels without the WireGuard module.
//
//	wgpeer genkey                      print a new private key (base64) and its public key
//	wgpeer pub PRIVATE                 print the public key of a private key
//	wgpeer up -name wg0 -private KEY -listen 51820 -peer PUB [-endpoint IP:PORT] -allowed 10.200.0.2/32
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: wgpeer genkey | pub KEY | up [flags]")
	}
	switch os.Args[1] {
	case "genkey":
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			fail(err.Error())
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k.Bytes()))
		fmt.Println(base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()))
	case "pub":
		k := mustKey(os.Args[2])
		pk, err := ecdh.X25519().NewPrivateKey(k)
		if err != nil {
			fail(err.Error())
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pk.PublicKey().Bytes()))
	case "up":
		up(os.Args[2:])
	default:
		fail("unknown command " + os.Args[1])
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "wgpeer:", msg)
	os.Exit(1)
}

func mustKey(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		fail("a key is 32 bytes in base64")
	}
	return b
}

func up(args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	name := fs.String("name", "wg0", "name of the TUN interface")
	priv := fs.String("private", "", "own private key (base64)")
	listen := fs.Int("listen", 51820, "UDP port")
	peer := fs.String("peer", "", "the other side's public key (base64)")
	endpoint := fs.String("endpoint", "", "the other side's address and port (empty: wait to be contacted)")
	allowed := fs.String("allowed", "", "addresses that may come from the peer, for example 10.200.0.2/32")
	fs.Parse(args)

	t, err := tun.CreateTUN(*name, 1420)
	if err != nil {
		fail("cannot create the TUN device: " + err.Error())
	}
	dev := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wgpeer: "))
	// The UAPI text form takes keys in hex.
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s\n",
		hex.EncodeToString(mustKey(*priv)), *listen, hex.EncodeToString(mustKey(*peer)), *allowed)
	if *endpoint != "" {
		cfg += "endpoint=" + *endpoint + "\n"
	}
	if err := dev.IpcSet(cfg); err != nil {
		fail("configuration: " + err.Error())
	}
	if err := dev.Up(); err != nil {
		fail(err.Error())
	}
	fmt.Printf("%s up, listening on UDP %d\n", *name, *listen)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	select {
	case <-ch:
	case <-dev.Wait():
	}
	dev.Close()
}
