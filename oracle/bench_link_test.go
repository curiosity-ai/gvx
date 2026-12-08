package main

// Go side of the link endpoint benchmarks: the per-packet paths of channel,
// ethernet, loopback, sniffer, and fifo. Packet builders come from
// golden_link.go. C# twins: bench/Gvx.Benchmarks/LinkBench.cs.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/qdisc/fifo"
	"z.gfire.dev/gvx/pkg/tcpip/link/sniffer"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

type lnkSink struct{ n int }

func (s *lnkSink) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) { s.n++ }
func (s *lnkSink) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer)    {}

type lnkDiscard struct{}

func (lnkDiscard) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	return pkts.Len(), nil
}

var lnkBenchPayload = make([]byte, 64)

// lnkBenchWrite writes one fresh outbound packet through e.
func lnkBenchWrite(e stack.LinkWriter, addHeader stack.LinkEndpoint) {
	p := lnkNewPkt(header.IPv4ProtocolNumber, lnkBenchPayload, lnkMACs[0], lnkMACs[1], tcpip.Address{})
	if addHeader != nil {
		addHeader.AddHeader(p)
	}
	var l stack.PacketBufferList
	l.PushBack(p)
	e.WritePackets(l)
	l.Reset()
}

func BenchmarkLinkChannelWriteRead(b *testing.B) {
	c := channel.New(4, 1500, lnkMACs[0])
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		lnkBenchWrite(c, nil)
		c.Read().DecRef()
	}
}

func BenchmarkLinkEthernetDeliver(b *testing.B) {
	c := channel.New(4, 1500, lnkMACs[0])
	e := ethernet.New(c)
	sink := &lnkSink{}
	e.Attach(sink)
	frame := make([]byte, header.EthernetMinimumSize+64)
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: lnkMACs[1], DstAddr: lnkMACs[0], Type: header.IPv4ProtocolNumber})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		p := lnkInbound(frame)
		c.InjectInbound(0, p)
		p.DecRef()
	}
}

func BenchmarkLinkEthernetWrite(b *testing.B) {
	c := channel.New(4, 1500, lnkMACs[0])
	e := ethernet.New(c)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		lnkBenchWrite(e, e)
		c.Read().DecRef()
	}
}

func BenchmarkLinkLoopbackWrite(b *testing.B) {
	l := loopback.New()
	sink := &lnkSink{}
	l.Attach(sink)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		lnkBenchWrite(l, nil)
	}
}

func BenchmarkLinkSnifferWrite(b *testing.B) {
	c := channel.New(4, 1500, lnkMACs[0])
	s := sniffer.New(c)
	old := sniffer.LogPackets.Load()
	sniffer.LogPackets.Store(0)
	defer sniffer.LogPackets.Store(old)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		lnkBenchWrite(s, nil)
		c.Read().DecRef()
	}
}

func BenchmarkLinkFifoWrite(b *testing.B) {
	d := fifo.New(lnkDiscard{}, 1, 1000)
	defer d.Close()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		p := lnkInbound(lnkBenchPayload)
		d.WritePacket(p)
		p.DecRef()
	}
}
