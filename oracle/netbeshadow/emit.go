//go:build ignore

// This file is not part of the oracle build. oracle/golden_netbe_internal.go
// copies it next to the Linux sources of .references/pkg/netbackend in a
// temporary module, so it reaches the unexported helpers: the resolver
// configuration parsers, the dial answers and the ICMP message they send,
// and the WireGuard configuration checks. Every input prints with its
// result; tests/Gvx.Tests/NetbackendInternalGoldenTests.cs replays them.

package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func netbeQ(s string) string { return fmt.Sprintf("%q", s) }

func netbeE(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + netbeQ(err.Error())
}

func netbeList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = netbeQ(x)
	}
	return "[" + strings.Join(q, ",") + "]"
}

func netbeHex(s string) string { return hex.EncodeToString([]byte(s)) }

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	netbeDNS(w)
	netbeDial(w)
	netbeWG(w)
	netbePackets(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func netbeDNS(w *bufio.Writer) {
	for _, s := range []string{"", ".", "example.com", "example.com.", " Example.COM ", "a..b", "-a.b", "a-.b", "a_b.c", "a b", "x.y;z", "exé.com",
		strings.Repeat("a", 63) + ".b", strings.Repeat("a", 64) + ".b", strings.Repeat("abcdefghi.", 25) + "abc", strings.Repeat("abcdefghi.", 25) + "abcd", "search", "#x"} {
		d, ok := sanitizeSearchDomain(s)
		fmt.Fprintf(w, "searchdomain %s -> %t %s\n", netbeHex(s), ok, netbeQ(d))
	}
	for _, s := range []string{"rotate", " edns0 ", "single-request", "single-request-reopen", "no-tld-query", "trust-ad", "use-vc", "inet6", "ndots:0", "ndots:15", "ndots:16",
		"ndots:-1", "ndots:+3", "ndots:007", "ndots:x", "ndots:", "timeout:0", "timeout:1", "timeout:30", "timeout:31", "attempts:5", "attempts:6", "attempts:0", "debug:1", ":1", "ndots:99999999999999999999"} {
		o, ok := sanitizeResolvOption(s)
		fmt.Fprintf(w, "option %s -> %t %s\n", netbeHex(s), ok, netbeQ(o))
	}
	r := rand.New(rand.NewPCG(3, 4))
	for range 30 {
		var ds []string
		for range r.IntN(10) {
			ds = append(ds, strings.Repeat(string(rune('a'+r.IntN(26))), 1+r.IntN(90)))
		}
		fmt.Fprintf(w, "cap %s -> %s\n", netbeList(ds), netbeList(capSearchDomains(ds)))
	}
	fmt.Fprintf(w, "dedupe %s\n", netbeList(dedupeStrings([]string{"a", "b", "a", "", "c", "b", ""})))
	fmt.Fprintf(w, "format %s\n", netbeQ(formatGuestResolvConf("10.0.2.3", []string{"a.b", "c"}, []string{"ndots:2", "rotate"})))
	fmt.Fprintf(w, "format %s\n", netbeQ(formatGuestResolvConf("10.0.2.3", nil, nil)))

	texts := []string{
		"nameserver 8.8.8.8\nnameserver 1.1.1.1\n",
		"# comment\n; other\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch corp.example.com example.com\n",
		"nameserver 0.0.0.0\nnameserver ::\nnameserver bogus\nnameserver fe80::1%eth0\nnameserver ::ffff:1.2.3.4\nnameserver 2001:db8::1\n",
		"NAMESERVER 9.9.9.9\nnameserver\t8.8.4.4  # trailing\nnameserver 8.8.4.4\n",
		"domain a.example\nsearch b.example c.example\n",
		"search b.example c.example\ndomain a.example\n",
		"search -bad. ok.example #ignored more.example\nsearch\n",
		"search " + strings.Repeat("abcdefghijklmnopqrstuvwxyz0123456789.example ", 10) + "\n",
		"options ndots:3 timeout:2 attempts:9 rotate ndots:3 ; tail\noptions use-vc\n",
		"options ndots:1\noptions ndots:2\n",
		"search x.example x.example y.example\n",
		"\r\nnameserver 4.4.4.4\r\n",
		"nameserver",
		"",
	}
	for _, t := range texts {
		c := parseResolvConfConfig(t)
		fmt.Fprintf(w, "resolv %s -> %s %s %s\n", netbeHex(t), netbeList(c.servers), netbeList(c.search), netbeList(c.options))
	}
	for _, t := range texts {
		for _, fb := range []string{"nameserver 10.1.1.1\nnameserver 127.0.0.1\nnameserver ::1\nnameserver 10.1.1.1\nsearch fb.example\noptions ndots:4\n", "nameserver 192.168.1.1\n"} {
			p := parseResolvConfConfig(t)
			fbc := parseResolvConfConfig(fb)
			m := mergeSystemdFallback(p, fbc)
			fmt.Fprintf(w, "merge %s %s -> %t %s %s %s\n", netbeHex(t), netbeHex(fb), isOnlySystemdStub(p.servers), netbeList(m.servers), netbeList(m.search), netbeList(m.options))
		}
	}
	for _, s := range []string{"", "8.8.8.8", "8.8.8.8:5353", "[2001:db8::1]:53", "2001:db8::1", "::ffff:1.2.3.4", "1.2.3.4:0", "1.2.3.4:65536", "1.2.3.4:x", "1.2.3.4:", "host:53", "[::1", "a:b:c", " 9.9.9.9 ", "fe80::1%eth0", "[fe80::1%eth0]:53"} {
		ap, err := parseDNSServerAddrPort(s)
		fmt.Fprintf(w, "dnsserver %s -> %s %s\n", netbeHex(s), netbeE(err), ap)
	}
	for _, raw := range [][]string{{"8.8.8.8", "", " 1.1.1.1:5353 "}, {"8.8.8.8", "example.com"}, {}, {"x"}} {
		aps, err := ParseDNSServers(raw)
		ss, err2 := normalizeDNSServers(raw, true)
		fmt.Fprintf(w, "dnsservers %s -> %s %v %s %s\n", netbeList(raw), netbeE(err), aps, netbeE(err2), netbeList(ss))
	}
}

type netbeTimeoutErr struct{}

func (netbeTimeoutErr) Error() string   { return "timeout" }
func (netbeTimeoutErr) Timeout() bool   { return true }
func (netbeTimeoutErr) Temporary() bool { return false }

func netbeDial(w *bufio.Writer) {
	for _, e := range []syscall.Errno{0, 1, 100, 101, 110, 111, 112, 113, 115, 125} {
		a := dialErrnoAnswer(e)
		code, ok := a.icmpCode()
		fmt.Fprintf(w, "errno %d -> %d %s %d %t\n", int(e), int(a), a.String(), code, ok)
	}
	for _, c := range []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"plain", errors.New("x")},
		{"errno", syscall.EHOSTUNREACH},
		{"wrapped", fmt.Errorf("dial: %w", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETDOWN)})},
		{"timeout", netbeTimeoutErr{}},
		{"canceled", context.Canceled},
		{"deadline", context.DeadlineExceeded},
	} {
		a := classifyDialError(c.err)
		fmt.Fprintf(w, "classify %s -> %d\n", c.name, int(a))
	}
	// The ICMP message, through a host stack whose NIC 1 is a channel.
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	ep := channel.New(16, 1500, "")
	if err := s.CreateNIC(hostNICID, ep); err != nil {
		panic(err)
	}
	if err := s.AddProtocolAddress(hostNICID, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}).WithPrefix()}, stack.AddressProperties{}); err != nil {
		panic(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: hostNICID}})
	nf := &NATForwarder{stack: s, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, c := range []struct {
		id   stack.TransportEndpointID
		code header.ICMPv4Code
	}{
		{stack.TransportEndpointID{LocalPort: 80, LocalAddress: tcpip.AddrFrom4([4]byte{93, 184, 216, 34}), RemotePort: 40000, RemoteAddress: tcpip.AddrFrom4([4]byte{10, 0, 2, 15})}, header.ICMPv4HostUnreachable},
		{stack.TransportEndpointID{LocalPort: 443, LocalAddress: tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), RemotePort: 1, RemoteAddress: tcpip.AddrFrom4([4]byte{10, 0, 2, 15})}, header.ICMPv4NetUnreachable},
		{stack.TransportEndpointID{LocalPort: 443, LocalAddress: tcpip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: 1}), RemotePort: 1, RemoteAddress: tcpip.AddrFrom4([4]byte{10, 0, 2, 15})}, header.ICMPv4NetUnreachable},
	} {
		ok := nf.sendDestinationUnreachable(c.id, c.code)
		pkt := ep.Read()
		got := "none"
		if pkt != nil {
			got = hex.EncodeToString(pkt.ToView().AsSlice())
			pkt.DecRef()
		}
		fmt.Fprintf(w, "unreachable %d %s %d %s %d -> %t %s\n", c.id.LocalPort, c.id.LocalAddress, c.id.RemotePort, c.id.RemoteAddress, c.code, ok, got)
	}
}

func netbeWG(w *bufio.Writer) {
	key := func(seed byte) [32]byte {
		var k [32]byte
		for i := range k {
			k[i] = seed + byte(i*13)
		}
		return k
	}
	priv, peer, psk := key(1), key(77), key(200)
	// A low-order point: X25519 with it gives zero.
	var lowOrder [32]byte
	lowOrder[0] = 1
	b64 := func(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }
	inis := []string{
		"[Interface]\nPrivateKey = " + b64(priv) + "\nAddress = 10.0.2.15/24, fd00::2/64\nDNS = 1.1.1.1, example.com, [2001:db8::53]:5353\nMTU = 1380\nListenPort = 51820\n[Peer]\nPublicKey = " + b64(peer) + "\nPresharedKey = " + hex.EncodeToString(psk[:]) + "\nEndpoint = vpn.example:51820\nAllowedIPs = 0.0.0.0/0, ::/0,\nPersistentKeepalive = 25\n",
		"[interface]\nprivatekey=" + hex.EncodeToString(priv[:]) + " # comment\n;skip\n[PEER]\npublickey=" + b64(peer) + "\npersistentkeepalive = off\n",
		"PrivateKey = x\n",
		"[Peer]\n[Interface]\n",
		"[Interface]\n[Interface]\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n[Peer]\nPublicKey = " + b64(peer) + "\n[Peer]\n",
		"[Wat]\n",
		"[Interface]\nPrivateKey\n",
		"[Interface]\nPrivateKey = abc\n",
		"[Interface]\nAddress = 10.0.0.1, 10.0.0.2\n",
		"[Interface]\nAddress = nope\n",
		"[Interface]\nAddress = 10.0.0.1\n",
		"[Interface]\nMTU = -1\n",
		"[Interface]\nMTU = 99999999999\n",
		"[Interface]\nListenPort = 70000\n",
		"[Interface]\nPostUp = rm -rf /\n",
		"[Interface]\nFoo = 1\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n[Peer]\nAllowedIPs = 10.0.0.0/8, bad\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n[Peer]\nPersistentKeepalive = 65536\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n[Peer]\nBogus = 1\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n[Peer]\nPublicKey = " + b64(peer)[:20] + "\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n[Peer]\nPresharedKey = zz\n",
		"[Interface]\nPrivateKey = " + b64(priv) + "\n[Peer]\nEndpoint = 1.2.3.4:5\n",
		"",
	}
	for _, ini := range inis {
		cfg, err := ParseWireGuardINI(ini)
		fmt.Fprintf(w, "ini %s -> %s", netbeHex(ini), netbeE(err))
		if err == nil {
			fmt.Fprintf(w, " %s %s %s %q %s %s %v %d %d %q %s", hex.EncodeToString(cfg.PrivateKey[:]), hex.EncodeToString(cfg.PeerPublicKey[:]), hex.EncodeToString(cfg.PresharedKey[:]),
				cfg.PeerEndpoint, cfg.GuestIPv4, cfg.GuestIPv6, cfg.AllowedIPs, int64(cfg.PersistentKeepalive), cfg.MTU, cfg.ListenUDPAddr, netbeList(cfg.DNSServers))
		}
		fmt.Fprintln(w)
	}
	mk := func() WireGuardConfig {
		return WireGuardConfig{PrivateKey: priv, PeerPublicKey: peer, MTU: 1420, GuestIPv4: netip.MustParsePrefix("10.0.2.15/24"),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/8"), netip.MustParsePrefix("::/0")}}
	}
	cases := []struct {
		name string
		mod  func(c *WireGuardConfig)
	}{
		{"ok", func(c *WireGuardConfig) {}},
		{"nopriv", func(c *WireGuardConfig) { c.PrivateKey = [32]byte{} }},
		{"nopeer", func(c *WireGuardConfig) { c.PeerPublicKey = [32]byte{} }},
		{"loworder", func(c *WireGuardConfig) { c.PeerPublicKey = lowOrder }},
		{"zero25519", func(c *WireGuardConfig) { c.PeerPublicKey = [32]byte{0: 0, 31: 0x80} }},
		{"guest6", func(c *WireGuardConfig) { c.GuestIPv4 = netip.MustParsePrefix("fd00::1/64") }},
		{"guestnone", func(c *WireGuardConfig) { c.GuestIPv4 = netip.Prefix{} }},
		{"v6bad", func(c *WireGuardConfig) { c.GuestIPv6 = netip.MustParsePrefix("10.0.0.1/8") }},
		{"v6mapped", func(c *WireGuardConfig) { c.GuestIPv6 = netip.MustParsePrefix("::ffff:10.0.0.1/120") }},
		{"v6mtu", func(c *WireGuardConfig) { c.GuestIPv6 = netip.MustParsePrefix("fd00::2/64"); c.MTU = 1279 }},
		{"v6mtuok", func(c *WireGuardConfig) { c.GuestIPv6 = netip.MustParsePrefix("fd00::2/64"); c.MTU = 1280 }},
		{"mtu575", func(c *WireGuardConfig) { c.MTU = 575 }},
		{"mtumax", func(c *WireGuardConfig) { c.MTU = 65503 }},
		{"mtubig", func(c *WireGuardConfig) { c.MTU = 65504 }},
		{"allowedbad", func(c *WireGuardConfig) { c.AllowedIPs = append(c.AllowedIPs, netip.Prefix{}) }},
		{"ka", func(c *WireGuardConfig) { c.PersistentKeepalive = 25 * time.Second }},
		{"kafrac", func(c *WireGuardConfig) { c.PersistentKeepalive = 1500 * time.Millisecond }},
		{"kaneg", func(c *WireGuardConfig) { c.PersistentKeepalive = -time.Second }},
		{"kabig", func(c *WireGuardConfig) { c.PersistentKeepalive = 65536 * time.Second }},
		{"psk", func(c *WireGuardConfig) { c.PresharedKey = psk }},
	}
	for _, c := range cases {
		cfg := mk()
		c.mod(&cfg)
		err := validateWireGuardConfig(&cfg)
		fmt.Fprintf(w, "validate %s -> %s %v\n", c.name, netbeE(err), cfg.AllowedIPs)
		if err == nil {
			fmt.Fprintf(w, "ipc %s %s\n", c.name, netbeQ(wireGuardIPCConfig(cfg, netip.MustParseAddrPort("[2001:db8::9]:51820"))))
			fmt.Fprintf(w, "ipc %s %s\n", c.name, netbeQ(wireGuardIPCConfig(cfg, netip.AddrPort{})))
		}
	}
	// The equals case needs the public key of priv: derive it with a
	// validated config whose peer is that key.
	cfg := mk()
	pub := x25519Public(priv)
	cfg.PeerPublicKey = pub
	fmt.Fprintf(w, "validate equal %s -> %s\n", hex.EncodeToString(pub[:]), netbeE(validateWireGuardConfig(&cfg)))

	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		switch host {
		case "one.example":
			return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil
		case "none.example":
			return nil, nil
		case "zero.example":
			return []netip.Addr{netip.MustParseAddr("0.0.0.0")}, nil
		}
		return nil, errors.New("no such host")
	}
	for _, e := range []string{"", "1.2.3.4:51820", "[2001:db8::1]:1", "0.0.0.0:1", "1.2.3.4:0", "[::ffff:1.2.3.4]:9", "one.example:51820", "none.example:1", "zero.example:1", "bad.example:1", "one.example:x", "one.example", "a:b:c", "[::1"} {
		ap, err := resolveWireGuardPeerEndpoint(context.Background(), e, lookup)
		fmt.Fprintf(w, "endpoint %s -> %s %s\n", netbeHex(e), netbeE(err), ap)
	}
}

func x25519Public(priv [32]byte) [32]byte {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		panic(err)
	}
	var out [32]byte
	copy(out[:], k.PublicKey().Bytes())
	return out
}

func netbeFlowText(f NATPolicyFlow) string {
	a := func(x netip.Addr) string {
		if !x.IsValid() {
			return "-"
		}
		return x.String()
	}
	return fmt.Sprintf("%d %d %s %s %d %t", f.Direction, f.Protocol, a(f.Guest), a(f.Remote), f.Port, f.PortKnown)
}

// netbePackets prints natPacketPolicyFlow over random IPv4 and IPv6 packets
// with extension header chains, split into views at random points.
func netbePackets(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(21, 22))
	transport := func(proto uint8) []byte {
		switch proto {
		case 6:
			t := make([]byte, 20+4*r.IntN(2))
			binary_put16(t[0:], uint16(r.IntN(65536)))
			binary_put16(t[2:], []uint16{80, 443, 22, 0}[r.IntN(4)])
			t[12] = byte([]int{5, 5, 5, 6, 4, 2}[r.IntN(6)] << 4)
			return t[:max(0, len(t)-[]int{0, 0, 0, 10}[r.IntN(4)])]
		case 17:
			t := make([]byte, 8+r.IntN(4))
			binary_put16(t[0:], 1234)
			binary_put16(t[2:], []uint16{53, 123, 5353}[r.IntN(3)])
			binary_put16(t[4:], []uint16{8, 12, 7, 0}[r.IntN(4)])
			return t[:max(0, len(t)-[]int{0, 0, 0, 5}[r.IntN(4)])]
		}
		return make([]byte, r.IntN(12))
	}
	for i := range 400 {
		var pkt []byte
		var netProto tcpip.NetworkProtocolNumber
		if r.IntN(2) == 0 {
			netProto = header.IPv4ProtocolNumber
			proto := []uint8{6, 17, 1, 47, 6, 17}[r.IntN(6)]
			opts := 4 * r.IntN(3)
			payload := transport(proto)
			total := 20 + opts + len(payload)
			pkt = make([]byte, total)
			ip := header.IPv4(pkt)
			ip.Encode(&header.IPv4Fields{TotalLength: uint16(total), TTL: 64, Protocol: proto, SrcAddr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}), DstAddr: tcpip.AddrFrom4([4]byte{93, 184, byte(r.IntN(4)), 34})})
			pkt[0] = 0x40 | byte((20+opts)/4)
			copy(pkt[20+opts:], payload)
			if r.IntN(6) == 0 {
				binary_put16(pkt[6:], uint16(r.IntN(3)))
			}
			switch r.IntN(10) {
			case 0:
				binary_put16(pkt[2:], uint16(total+r.IntN(10)))
			case 1:
				pkt[0] = 0x44
			case 2:
				pkt = pkt[:r.IntN(len(pkt)+1)]
			}
		} else {
			netProto = header.IPv6ProtocolNumber
			var ext []byte
			next := []uint8{6, 17, 58, 6}[r.IntN(4)]
			inner := next
			var chain []uint8
			for range r.IntN(4) {
				chain = append(chain, []uint8{0, 43, 44, 60, 51, 253, 59, 0, 60}[r.IntN(9)])
			}
			// Build the chain backwards so each header names the next.
			for j := len(chain) - 1; j >= 0; j-- {
				id := chain[j]
				var h []byte
				switch id {
				case 44:
					h = make([]byte, 8)
					h[0] = next
					if r.IntN(3) == 0 {
						binary_put16(h[2:], uint16(8*(1+r.IntN(4))))
					}
					if r.IntN(8) == 0 {
						h[1] = 1
					}
				case 51:
					l := []int{1, 2, 4, 3}[r.IntN(4)]
					h = make([]byte, (l+2)*4)
					h[0], h[1] = next, byte(l)
				case 253:
					h = make([]byte, 8)
					h[0] = next
					if r.IntN(4) == 0 {
						h[1] = 1
					}
				default:
					l := r.IntN(3)
					h = make([]byte, (l+1)*8)
					h[0], h[1] = next, byte(l)
				}
				ext = append(h, ext...)
				next = id
			}
			payload := transport(inner)
			body := append(ext, payload...)
			pkt = make([]byte, 40+len(body))
			ip := header.IPv6(pkt)
			ip.Encode(&header.IPv6Fields{PayloadLength: uint16(len(body)), TransportProtocol: tcpip.TransportProtocolNumber(next), HopLimit: 64,
				SrcAddr: tcpip.AddrFrom16([16]byte{0xfd, 15: 2}), DstAddr: tcpip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(r.IntN(4))})})
			copy(pkt[40:], body)
			switch r.IntN(10) {
			case 0:
				binary_put16(pkt[4:], uint16(len(body)+5))
			case 1:
				pkt = pkt[:r.IntN(len(pkt)+1)]
			}
		}
		var cuts []int
		for range r.IntN(4) {
			if len(pkt) > 1 {
				cuts = append(cuts, 1+r.IntN(len(pkt)-1))
			}
		}
		sortInts(cuts)
		var buf buffer.Buffer
		prev := 0
		var cutText []string
		for _, c := range append(cuts, len(pkt)) {
			if c <= prev {
				continue
			}
			buf.Append(buffer.NewViewWithData(pkt[prev:c]))
			cutText = append(cutText, fmt.Sprint(c))
			prev = c
		}
		for _, dir := range []NATPolicyDirection{NATPolicyEgress, NATPolicyIngress} {
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf.Clone()})
			p.NetworkProtocolNumber = netProto
			f, ok := natPacketPolicyFlow(p, dir)
			p.DecRef()
			fmt.Fprintf(w, "pkt %d %s %s %d %d -> %t %s\n", i, hex.EncodeToString(pkt), strings.Join(append([]string{"0"}, cutText...), ","), netProto, dir, ok, netbeFlowText(f))
		}
		buf.Release()
	}
}

func binary_put16(b []byte, v uint16) { b[0], b[1] = byte(v>>8), byte(v) }

func sortInts(xs []int) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j] < xs[j-1]; j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}
