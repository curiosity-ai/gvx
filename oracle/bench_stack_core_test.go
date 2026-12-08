package main

// Go side of the stack demux and route lookup benchmarks. The test protocols
// come from golden_stack_core.go. C# twins: bench/Gvx.Benchmarks/StackCoreBench.cs.

import (
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

type countEndpoint struct{ n int }

func (e *countEndpoint) HandlePacket(stack.TransportEndpointID, *stack.PacketBuffer) { e.n++ }
func (*countEndpoint) HandleError(stack.TransportError, *stack.PacketBuffer)         {}
func (*countEndpoint) Abort()                                                        {}
func (*countEndpoint) Wait()                                                         {}

// benchStack builds a stack with three NICs, an address on each, 16 routes,
// and 64 endpoints on distinct ports plus one wildcard listener.
func benchStack() (*stack.Stack, *chanLink, *countEndpoint) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{} }},
		TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return &ttProtocol{} }},
		Clock:              faketime.NewManualClock(),
		RandSource:         &splitMixSource{s: 7},
		SecureRNG:          bytes.NewReader(make([]byte, 64)),
	})
	var first *chanLink
	for id := tcpip.NICID(1); id <= 3; id++ {
		l := &chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(id)}), mtu: 1500}
		if err := s.CreateNIC(id, l); err != nil {
			panic(err)
		}
		if first == nil {
			first = l
		}
		addr := tcpip.AddrFrom4([4]byte{10, 0, byte(id), 1})
		if err := s.AddProtocolAddress(id, tcpip.ProtocolAddress{Protocol: tnProto, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
			panic(err)
		}
	}
	var table []tcpip.Route
	for i := 0; i < 15; i++ {
		table = append(table, tcpip.Route{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{172, 16, byte(i), 0}), PrefixLen: 24}.Subnet(), Gateway: tcpip.AddrFrom4([4]byte{10, 0, 2, 9}), NIC: 2})
	}
	table = append(table, tcpip.Route{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), Gateway: tcpip.AddrFrom4([4]byte{10, 0, 3, 9}), NIC: 3})
	s.SetRouteTable(table)
	for p := 0; p < 64; p++ {
		id := stack.TransportEndpointID{LocalPort: uint16(1000 + p), LocalAddress: tcpip.AddrFrom4([4]byte{10, 0, 1, 1})}
		if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{tnProto}, ttProto, id, &countEndpoint{}, ports.Flags{}, 0); err != nil {
			panic(err)
		}
	}
	target := &countEndpoint{}
	id := stack.TransportEndpointID{LocalPort: 80, LocalAddress: tcpip.AddrFrom4([4]byte{10, 0, 1, 1}), RemotePort: 4000, RemoteAddress: tcpip.AddrFrom4([4]byte{192, 168, 1, 5})}
	if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{tnProto}, ttProto, id, target, ports.Flags{}, 0); err != nil {
		panic(err)
	}
	return s, first, target
}

func benchFrame() []byte {
	b := make([]byte, tnHdrLen+ttHdrLen+32)
	copy(b[0:4], []byte{10, 0, 1, 1})
	copy(b[4:8], []byte{192, 168, 1, 5})
	b[8] = byte(ttProto)
	b[9] = 64
	binary.BigEndian.PutUint16(b[10:], 4000)
	binary.BigEndian.PutUint16(b[12:], 80)
	return b
}

func BenchmarkStackDemux(b *testing.B) {
	b.Run("Deliver", func(b *testing.B) {
		s, l, target := benchStack()
		defer s.Destroy()
		frame := benchFrame()
		for b.Loop() {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			pkt.NICID = 1
			l.disp.DeliverNetworkPacket(tnProto, pkt)
			pkt.DecRef()
		}
		sink += uint64(target.n)
	})
	b.Run("FindTransportEndpoint", func(b *testing.B) {
		s, _, _ := benchStack()
		defer s.Destroy()
		id := stack.TransportEndpointID{LocalPort: 80, LocalAddress: tcpip.AddrFrom4([4]byte{10, 0, 1, 1}), RemotePort: 4000, RemoteAddress: tcpip.AddrFrom4([4]byte{192, 168, 1, 5})}
		for b.Loop() {
			if s.FindTransportEndpoint(tnProto, ttProto, id, 1) != nil {
				sink++
			}
		}
	})
}

func BenchmarkStackRoute(b *testing.B) {
	s, _, _ := benchStack()
	defer s.Destroy()
	for _, c := range []struct {
		name string
		dst  tcpip.Address
	}{
		{"Gateway", tcpip.AddrFrom4([4]byte{172, 16, 9, 7})},
		{"Default", tcpip.AddrFrom4([4]byte{8, 8, 8, 8})},
	} {
		b.Run("FindRoute/"+c.name, func(b *testing.B) {
			for b.Loop() {
				r, err := s.FindRoute(0, tcpip.Address{}, c.dst, tnProto, false)
				if err != nil {
					b.Fatal(err)
				}
				sink += uint64(r.NICID())
				r.Release()
			}
		})
	}
}
