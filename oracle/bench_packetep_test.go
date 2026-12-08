package main

// Go side of the packet endpoint benchmark: one inbound frame delivered to a
// raw ETH_P_ALL packet socket, then read. C# twin:
// bench/Gvx.Benchmarks/PacketEndpointBench.cs.

import (
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/packet"
	"z.gfire.dev/gvx/pkg/waiter"
)

func BenchmarkPacketEndpointReceiveRead(b *testing.B) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{noRes: true} }},
		Clock:            faketime.NewManualClock(),
	})
	ch := channel.New(4, 1500, pktepLinkAddrs[1])
	if err := s.CreateNICWithOptions(1, ethernet.New(ch), stack.NICOptions{DeliverLinkPackets: true}); err != nil {
		b.Fatal(err)
	}
	ep := packet.NewEndpoint(s, false, header.EthernetProtocolAll, &waiter.Queue{})
	defer ep.Close()
	frame := make([]byte, header.EthernetMinimumSize+64)
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: pktepLinkAddrs[2], DstAddr: pktepLinkAddrs[1], Type: tnProto})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
		ch.InjectInbound(0, pkt)
		pkt.DecRef()
		if _, err := ep.Read(io.Discard, tcpip.ReadOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}
