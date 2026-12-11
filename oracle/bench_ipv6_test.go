package main

// Go side of the IPv6 benchmarks: the receive path, the write path with and
// without fragmentation, and reassembly. C# twins:
// bench/Gvx.Benchmarks/Ipv6Bench.cs.

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func ip6BenchStack(b *testing.B) (*stack.Stack, *ip4NullLink) {
	var log []string
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return &ip6Transport{ip4Transport{log: &log}} }},
		Clock:              faketime.NewManualClock(),
		RandSource:         &splitMixSource{s: 7},
		SecureRNG:          &ip4Reader{s: splitMixSource{s: 8}},
	})
	l := &ip4NullLink{chanLink: chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500}}
	if err := s.CreateNIC(1, l); err != nil {
		b.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: ip6Addrs[2], PrefixLen: 64}}, stack.AddressProperties{}); err != nil {
		b.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: ip6Addrs[2], PrefixLen: 64}.Subnet(), NIC: 1}})
	if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber}, ip6Proto, stack.TransportEndpointID{LocalPort: 80}, &ip4NullEndpoint{}, ports.Flags{}, 0); err != nil {
		b.Fatal(err)
	}
	return s, l
}

// ip6BenchDatagram is a datagram from 2001:db8:1::5 to 2001:db8:1::1 with
// an optional fragment header.
func ip6BenchDatagram(frag []byte, payload []byte) []byte {
	next := uint8(ip6Proto)
	var body []byte
	if frag != nil {
		next = 44
		body = append(body, frag...)
	}
	body = append(body, payload...)
	return append(ip6Header(ip6Addrs[4], ip6Addrs[2], next, 64, 0, len(body)), body...)
}

// ip6BenchFragHeader is a fragment header for the test transport.
func ip6BenchFragHeader(off int, more bool, id uint32) []byte {
	fh := []byte{uint8(ip6Proto), 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(fh[2:], uint16(off/8)<<3)
	if more {
		fh[3] |= 1
	}
	binary.BigEndian.PutUint32(fh[4:], id)
	return fh
}

func BenchmarkIpv6Receive(b *testing.B) {
	s, l := ip6BenchStack(b)
	defer s.Destroy()
	frame := ip6BenchDatagram(nil, ip4BenchPayload(44))
	b.Run("Deliver", func(b *testing.B) {
		for b.Loop() {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			l.disp.DeliverNetworkPacket(ipv6.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	})
}

func BenchmarkIpv6Write(b *testing.B) {
	s, _ := ip6BenchStack(b)
	defer s.Destroy()
	rt, err := s.FindRoute(0, tcpip.Address{}, ip6Addrs[4], ipv6.ProtocolNumber, false)
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Release()
	for _, c := range []struct {
		name string
		size int
	}{{"Small", 100}, {"Fragment", 3000}} {
		data := ip4BenchPayload(c.size)
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(rt.MaxHeaderLength()), Payload: buffer.MakeWithData(data)})
				if err := rt.WritePacket(stack.NetworkHeaderParams{Protocol: ip6Proto, TTL: 64}, pkt); err != nil {
					b.Fatal(err)
				}
				pkt.DecRef()
			}
		})
	}
}

func BenchmarkIpv6Reassemble(b *testing.B) {
	s, l := ip6BenchStack(b)
	defer s.Destroy()
	payload := ip4BenchPayload(1024)
	first := ip6BenchDatagram(ip6BenchFragHeader(0, true, 9), payload[:512])
	second := ip6BenchDatagram(ip6BenchFragHeader(512, false, 9), payload[512:])
	b.Run("TwoFragments", func(b *testing.B) {
		for b.Loop() {
			for _, f := range [][]byte{first, second} {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(f)})
				l.disp.DeliverNetworkPacket(ipv6.ProtocolNumber, pkt)
				pkt.DecRef()
			}
		}
	})
}
