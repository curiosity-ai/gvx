package main

// Go side of the bridge benchmarks: one frame through a bridge port to a
// learned port (unicast) or to every other port (flood). C# twins:
// bench/Gvx.Benchmarks/BridgeBench.cs.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// brgBench is a bridge with three ports. Host 1 sits behind port 1.
type brgBench struct {
	links [3]*channel.Endpoint
	uni   []byte
	flood []byte
}

func newBrgBench(b *testing.B) *brgBench {
	s := stack.New(stack.Options{})
	br := stack.NewBridgeEndpoint(1500)
	br.SetLinkAddress(brgMACs[4])
	if err := s.CreateNIC(1, br); err != nil {
		b.Fatal(err)
	}
	t := &brgBench{}
	for i := range t.links {
		id := tcpip.NICID(10 + i)
		t.links[i] = channel.New(64, 1500, brgMACs[5+i])
		if err := s.CreateNIC(id, ethernet.New(t.links[i])); err != nil {
			b.Fatal(err)
		}
		if err := s.SetNICCoordinator(id, 1); err != nil {
			b.Fatal(err)
		}
	}
	body := make([]byte, 64)
	t.uni = brgFrame(brgMACs[0], brgMACs[1], header.IPv4ProtocolNumber, body)
	t.flood = brgFrame(brgMACs[0], brgMACs[3], header.IPv4ProtocolNumber, body)
	// Host 1 talks first, so the bridge learns its port.
	t.inject(1, brgFrame(brgMACs[1], brgMACs[0], header.IPv4ProtocolNumber, body))
	for _, l := range t.links {
		l.Drain()
	}
	return t
}

func (t *brgBench) inject(port int, frame []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	t.links[port].InjectInbound(0, pkt)
	pkt.DecRef()
}

func BenchmarkBridgeForwardUnicast(b *testing.B) {
	t := newBrgBench(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		t.inject(0, t.uni)
		t.links[1].Read().DecRef()
	}
}

func BenchmarkBridgeForwardFlood(b *testing.B) {
	t := newBrgBench(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		t.inject(0, t.flood)
		t.links[1].Read().DecRef()
		t.links[2].Read().DecRef()
	}
}
