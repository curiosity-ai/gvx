package main

// Go side of the gonet comparison. The C# twin lives in
// bench/Gvx.Benchmarks/GonetBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

// gonetBenchStacks returns two stacks joined by a pipe link.
func gonetBenchStacks(b *testing.B) [2]*stack.Stack {
	var ss [2]*stack.Stack
	l0, l1 := pipe.New("", "", 65536)
	links := []stack.LinkEndpoint{l0, l1}
	for side := range ss {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		})
		if err := s.CreateNIC(1, links[side]); err != nil {
			b.Fatal(err)
		}
		addr := gnAddrs[side]
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
			b.Fatal(err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}.Subnet(), NIC: 1}})
		ss[side] = s
	}
	return ss
}

func BenchmarkGonet(b *testing.B) {
	b.Run("UDPWriteRead", func(b *testing.B) {
		ss := gonetBenchStacks(b)
		defer func() {
			for _, s := range ss {
				s.Close()
			}
		}()
		a, err := gonet.DialUDP(ss[0], &tcpip.FullAddress{Addr: gnAddrs[0], Port: 7000}, &tcpip.FullAddress{Addr: gnAddrs[1], Port: 7001}, ipv4.ProtocolNumber)
		if err != nil {
			b.Fatal(err)
		}
		c, err := gonet.DialUDP(ss[1], &tcpip.FullAddress{Addr: gnAddrs[1], Port: 7001}, &tcpip.FullAddress{Addr: gnAddrs[0], Port: 7000}, ipv4.ProtocolNumber)
		if err != nil {
			b.Fatal(err)
		}
		msg := make([]byte, 512)
		buf := make([]byte, 2048)
		for b.Loop() {
			if _, err := a.Write(msg); err != nil {
				b.Fatal(err)
			}
			n, err := c.Read(buf)
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(n)
		}
		a.Close()
		c.Close()
	})
}
