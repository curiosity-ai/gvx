package main

// Go side of the IPv4 benchmarks: the receive path, the write path with and
// without fragmentation, and reassembly. C# twins:
// bench/Gvx.Benchmarks/Ipv4Bench.cs.

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// ip4NullLink is a link endpoint that counts written packets.
type ip4NullLink struct {
	chanLink
	n int
}

func (l *ip4NullLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	l.n += pkts.Len()
	return pkts.Len(), nil
}

// ip4NullEndpoint is a transport endpoint that counts packets.
type ip4NullEndpoint struct{ n int }

func (e *ip4NullEndpoint) HandlePacket(stack.TransportEndpointID, *stack.PacketBuffer) { e.n++ }
func (*ip4NullEndpoint) HandleError(stack.TransportError, *stack.PacketBuffer)          {}
func (*ip4NullEndpoint) Abort()                                                         {}
func (*ip4NullEndpoint) Wait()                                                          {}

func ip4BenchStack(b *testing.B) (*stack.Stack, *ip4NullLink) {
	var log []string
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return &ip4Transport{log: &log} }},
		Clock:              faketime.NewManualClock(),
		RandSource:         &splitMixSource{s: 7},
		SecureRNG:          &ip4Reader{s: splitMixSource{s: 8}},
	})
	l := &ip4NullLink{chanLink: chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500}}
	if err := s.CreateNIC(1, l); err != nil {
		b.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: ip4Addrs[0], PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
		b.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: ip4Addrs[0], PrefixLen: 24}.Subnet(), NIC: 1}})
	if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}, ip4Proto, stack.TransportEndpointID{LocalPort: 80}, &ip4NullEndpoint{}, ports.Flags{}, 0); err != nil {
		b.Fatal(err)
	}
	return s, l
}

// ip4BenchDatagram is a 64-byte datagram from 10.0.0.2 to port 80 of 10.0.0.1.
func ip4BenchDatagram(id uint16, flags uint8, off uint16, payload []byte) []byte {
	return append(ip4Header(ip4Addrs[1], ip4Addrs[0], uint8(ip4Proto), 64, id, flags, off, nil, len(payload)), payload...)
}

func ip4BenchPayload(n int) []byte {
	p := make([]byte, n)
	binary.BigEndian.PutUint16(p, 4000)
	binary.BigEndian.PutUint16(p[2:], 80)
	for i := 4; i < n; i++ {
		p[i] = byte(i)
	}
	return p
}

func BenchmarkIpv4Receive(b *testing.B) {
	s, l := ip4BenchStack(b)
	defer s.Destroy()
	frame := ip4BenchDatagram(1, 0, 0, ip4BenchPayload(44))
	b.Run("Deliver", func(b *testing.B) {
		for b.Loop() {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			l.disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	})
}

func BenchmarkIpv4Write(b *testing.B) {
	s, _ := ip4BenchStack(b)
	defer s.Destroy()
	rt, err := s.FindRoute(0, tcpip.Address{}, ip4Addrs[1], ipv4.ProtocolNumber, false)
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
				if err := rt.WritePacket(stack.NetworkHeaderParams{Protocol: ip4Proto, TTL: 64}, pkt); err != nil {
					b.Fatal(err)
				}
				pkt.DecRef()
			}
		})
	}
}

func BenchmarkIpv4Reassemble(b *testing.B) {
	s, l := ip4BenchStack(b)
	defer s.Destroy()
	payload := ip4BenchPayload(1024)
	first := ip4BenchDatagram(9, header.IPv4FlagMoreFragments, 0, payload[:512])
	second := ip4BenchDatagram(9, 0, 512, payload[512:])
	b.Run("TwoFragments", func(b *testing.B) {
		for b.Loop() {
			for _, f := range [][]byte{first, second} {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(f)})
				l.disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
			}
		}
	})
}
