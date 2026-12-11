package main

// Go side of the pkg/netbackend comparison. The C# twin lives in
// bench/Gvx.Benchmarks/NetbackendBench.cs under the same names.

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"

	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

// BenchmarkNetbackendLink/RoundTrip forwards one 100-byte UDP datagram from
// the peer of a PacketLink to a guest socket and one reply back: frame
// decode and injection, then the eth0 drain, framing, and stream write.
func BenchmarkNetbackendLink(b *testing.B) {
	b.Run("RoundTrip", func(b *testing.B) {
		peer, conn := net.Pipe()
		s, pl, err := netbackend.NewPacketLinkStack(netbackend.PacketLinkConfig{Conn: conn})
		if err != nil {
			b.Fatal(err)
		}
		defer pl.Close()
		uc, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: netbackend.Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}), Port: 7000}, nil, ipv4.ProtocolNumber)
		if err != nil {
			b.Fatal(err)
		}
		defer uc.Close()
		frame := netbeLinkUDPFrame(netip.MustParseAddrPort("10.0.2.2:53"), netip.MustParseAddrPort("10.0.2.15:7000"), netbeLinkPattern(100, 1), false)
		wire := make([]byte, 4+len(frame))
		binary.BigEndian.PutUint32(wire, uint32(len(frame)))
		copy(wire[4:], frame)
		reply := netbeLinkPattern(100, 2)
		dst := &net.UDPAddr{IP: net.IPv4(10, 0, 2, 2), Port: 53}
		buf := make([]byte, 2000)
		in := make([]byte, 2000)
		var hdr [4]byte
		for b.Loop() {
			if _, err := peer.Write(wire); err != nil {
				b.Fatal(err)
			}
			if _, _, err := uc.ReadFrom(buf); err != nil {
				b.Fatal(err)
			}
			if _, err := uc.WriteTo(reply, dst); err != nil {
				b.Fatal(err)
			}
			if _, err := io.ReadFull(peer, hdr[:]); err != nil {
				b.Fatal(err)
			}
			if _, err := io.ReadFull(peer, in[:binary.BigEndian.Uint32(hdr[:])]); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkNetbackendPolicy/Allows evaluates one egress flow against a
// compiled policy of eight rules.
func BenchmarkNetbackendPolicy(b *testing.B) {
	b.Run("Allows", func(b *testing.B) {
		cfg := netbackend.NATPolicyConfig{Egress: netbackend.NATPolicyDirectionConfig{Default: "deny"}, Ingress: netbackend.NATPolicyDirectionConfig{Default: "deny"}}
		for _, c := range []string{"192.168.0.0/16", "172.16.0.0/12", "fd00::/8", "1.2.3.4", "8.8.8.8", "9.9.9.9", "10.1.0.0/16"} {
			cfg.Egress.Rules = append(cfg.Egress.Rules, netbackend.NATPolicyRule{Action: "deny", CIDR: c, Protocol: "udp"})
		}
		cfg.Egress.Rules = append(cfg.Egress.Rules, netbackend.NATPolicyRule{Action: "allow", CIDR: "10.0.0.0/8", Protocol: "tcp", Ports: "1-1024"})
		c, err := netbackend.CompileNATPolicy(&cfg)
		if err != nil {
			b.Fatal(err)
		}
		p := netbackend.NewNATPolicy(c, netip.AddrPort{})
		flow := netbackend.NATPolicyFlow{Direction: netbackend.NATPolicyEgress, Protocol: 6, Guest: netip.MustParseAddr("10.0.2.15"), Remote: netip.MustParseAddr("10.1.2.3"), Port: 80, PortKnown: true}
		n := 0
		for b.Loop() {
			for range 1024 {
				if p.Allows(flow) {
					n++
				}
			}
		}
		sink += uint64(n)
	})
}
