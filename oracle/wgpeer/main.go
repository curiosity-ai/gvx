// Command wgpeer is a userspace WireGuard peer for interoperability tests:
// wireguard-go over a loopback UDP socket, with the gvx netstack behind a
// wgtun device. Its tunnel address answers ICMP echo and serves:
//
//	TCP 7   echo
//	TCP 80  HTTP: "/" returns "hello from wgpeer\n"; "/bytes?n=N" returns N bytes
//	        whose byte i is i*7+3 mod 251
//	UDP 7   echo
//
// It prints "ready port=<udp port> pub=<hex public key>" once serving, then
// runs until stdin closes. With -dial addr:port it also connects to the
// peer's side of the tunnel after the start, sends -send, prints
// "dial ok <reply>" or "dial err <message>", and keeps serving.
//
// tests/Gvx.Tests/WireguardInteropTests.cs and scripts/gvx-boot-e2e.sh run it.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/wgtun"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "UDP address of the WireGuard socket")
	priv := flag.String("private", "", "hex private key")
	peerPub := flag.String("peer-public", "", "hex public key of the peer")
	peerEndpoint := flag.String("peer-endpoint", "", "ip:port of the peer, if known")
	psk := flag.String("psk", "", "hex preshared key")
	address := flag.String("address", "10.0.2.2/24", "tunnel address of this side")
	allowed := flag.String("allowed", "10.0.2.0/24", "comma-separated prefixes routed to the peer")
	keepalive := flag.Int("keepalive", 0, "persistent keepalive interval in seconds; non-zero starts a handshake at once")
	dial := flag.String("dial", "", "addr:port to connect to through the tunnel after the start")
	send := flag.String("send", "ping", "text that -dial sends")
	verbose := flag.Bool("v", false, "log wireguard-go messages to stderr")
	flag.Parse()

	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fatal(err)
	}
	pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	prefix := netip.MustParsePrefix(*address)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
		HandleLocal:        true,
	})
	ep := channel.New(512, 1420, "")
	tn := wgtun.New(ep, "wgpeer0")
	if err := s.CreateNIC(1, ep); err != nil {
		fatal(fmt.Errorf("create NIC: %s", err))
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(prefix.Addr().As4()), PrefixLen: prefix.Bits()},
	}, stack.AddressProperties{}); err != nil {
		fatal(fmt.Errorf("add address: %s", err))
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	if *verbose {
		logger = device.NewLogger(device.LogLevelVerbose, "wgpeer: ")
		logger.Verbosef = func(f string, a ...any) { fmt.Fprintf(os.Stderr, "wgpeer: "+f+"\n", a...) }
		logger.Errorf = logger.Verbosef
	}
	dev := device.NewDevice(tn, conn.NewDefaultBind(), logger)
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "private_key=%s\nlisten_port=%d\npublic_key=%s\n", *priv, port, *peerPub)
	if *psk != "" {
		fmt.Fprintf(&cfg, "preshared_key=%s\n", *psk)
	}
	if *peerEndpoint != "" {
		fmt.Fprintf(&cfg, "endpoint=%s\n", *peerEndpoint)
	}
	fmt.Fprintf(&cfg, "persistent_keepalive_interval=%d\n", *keepalive)
	for _, a := range strings.Split(*allowed, ",") {
		fmt.Fprintf(&cfg, "allowed_ip=%s\n", a)
	}
	if err := dev.IpcSet(cfg.String()); err != nil {
		fatal(err)
	}

	local := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(prefix.Addr().As4())}
	serveEcho(s, local)
	serveUDPEcho(s, local)
	serveHTTP(s, local)

	if err := dev.Up(); err != nil {
		fatal(err)
	}
	pub := publicKey(*priv)
	fmt.Printf("ready port=%d pub=%s\n", port, pub)

	if *dial != "" {
		go dialPeer(s, *dial, *send)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	dev.Close()
}

func publicKey(privHex string) string {
	b, err := hex.DecodeString(privHex)
	if err != nil {
		fatal(err)
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		fatal(err)
	}
	return hex.EncodeToString(pub)
}

func serveEcho(s *stack.Stack, local tcpip.FullAddress) {
	local.Port = 7
	ln, err := gonet.ListenTCP(s, local, ipv4.ProtocolNumber)
	if err != nil {
		fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
}

func serveUDPEcho(s *stack.Stack, local tcpip.FullAddress) {
	local.Port = 7
	c, err := gonet.DialUDP(s, &local, nil, ipv4.ProtocolNumber)
	if err != nil {
		fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteTo(buf[:n], from)
		}
	}()
}

func serveHTTP(s *stack.Stack, local tcpip.FullAddress) {
	local.Port = 80
	ln, err := gonet.ListenTCP(s, local, ipv4.ProtocolNumber)
	if err != nil {
		fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello from wgpeer\n")
	})
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		bw := bufio.NewWriterSize(w, 32<<10)
		for i := 0; i < n; i++ {
			bw.WriteByte(byte((i*7 + 3) % 251))
		}
		bw.Flush()
	})
	go func() { _ = http.Serve(ln, mux) }()
}

func dialPeer(s *stack.Stack, target, msg string) {
	ap := netip.MustParseAddrPort(target)
	deadline := time.Now().Add(20 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ap.Addr().As4()), Port: ap.Port()}, ipv4.ProtocolNumber)
		cancel()
		if err != nil {
			if time.Now().After(deadline) {
				fmt.Printf("dial err %v\n", err)
				return
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write([]byte(msg)); err != nil {
			fmt.Printf("dial err %v\n", err)
			return
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil {
			fmt.Printf("dial err %v\n", err)
			return
		}
		c.Close()
		fmt.Printf("dial ok %s\n", buf)
		return
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "wgpeer:", err)
	os.Exit(1)
}
