package main

// Go side of the iptables, conntrack, and GRO benchmarks. The world, table
// text, and packet builder come from golden_iptables.go. C# twins:
// bench/Gvx.Benchmarks/IptablesBench.cs.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/stack/gro"
)

const iptBenchNATSpec = "1.6.00000000.00000000.0.00000000.00000000.0.-.0.-.0~p22/22~D;" +
	"1.6.00000000.00000000.0.00000000.00000000.0.-.0.-.0~p80/80~N0a000003/8080/1/1;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.eth1.0~-~M0/0;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~E" +
	"|0.3.-1.4.5|2.3.-1.4.6"

const iptBenchFilterSpec = "0.0.00000000.00000000.0.01020304.ffffffff.0.-.0.-.0~-~D;" +
	"1.17.00000000.00000000.0.00000000.00000000.0.-.0.-.0~p53/53~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.eth0.0.eth1.0~p8080/8080~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~D;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
	"0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~E" +
	"|-1.0.3.5.-1|-1.2.4.5.-1"

type iptBench struct {
	w        *iptWorld
	b        []byte
	nhl, thl int
	ep1, ep2 stack.AddressableEndpoint
	r2       *stack.Route
}

func iptBenchPacket(b []byte, nhl, thl int) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.NetworkHeader().Consume(nhl)
	pkt.TransportHeader().Consume(thl)
	pkt.TransportProtocolNumber = tcpip.TransportProtocolNumber(b[9])
	return pkt
}

func newIptBench(f iptFlow) *iptBench {
	w := iptNewWorld(7)
	b, nhl, thl := iptBuild(&f)
	return &iptBench{w: w, b: b, nhl: nhl, thl: thl, ep1: w.addressEP(1, false), ep2: w.addressEP(2, false), r2: w.routes["false2"]}
}

func (ib *iptBench) runIn() bool {
	pkt := iptBenchPacket(ib.b, ib.nhl, ib.thl)
	it := ib.w.s.IPTables()
	ok := it.CheckPrerouting(pkt, ib.ep1, "eth0") && it.CheckInput(pkt, "eth0")
	pkt.DecRef()
	return ok
}

func (ib *iptBench) runFwd() bool {
	pkt := iptBenchPacket(ib.b, ib.nhl, ib.thl)
	it := ib.w.s.IPTables()
	ok := it.CheckPrerouting(pkt, ib.ep1, "eth0") && it.CheckForward(pkt, "eth0", "eth1") && it.CheckPostrouting(pkt, ib.r2, ib.ep2, "eth1")
	pkt.DecRef()
	return ok
}

// BenchmarkIptablesAcceptAll runs an established UDP packet through
// Prerouting and Input with forced accept-all tables.
func BenchmarkIptablesAcceptAll(b *testing.B) {
	ib := newIptBench(iptFlow{proto: header.UDPProtocolNumber, src: iptV4.remotes[0], dst: iptV4.locals[0], sport: 1000, dport: 53, payload: make([]byte, 32)})
	it := ib.w.s.IPTables()
	it.ForceReplaceTable(stack.FilterID, it.GetTable(stack.FilterID, false), false)
	ib.runIn()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !ib.runIn() {
			b.Fatal("dropped")
		}
	}
}

// BenchmarkIptablesNAT forwards a TCP ACK of a DNATed and masqueraded flow
// through a realistic NAT and filter table.
func BenchmarkIptablesNAT(b *testing.B) {
	ib := newIptBench(iptFlow{proto: header.TCPProtocolNumber, src: iptV4.remotes[0], dst: iptV4.remotes[3], sport: 40000, dport: 80, tcpFlags: header.TCPFlagSyn, seq: 100})
	it := ib.w.s.IPTables()
	it.ReplaceTable(stack.NATID, iptParseTable(iptBenchNATSpec, false), false)
	it.ReplaceTable(stack.FilterID, iptParseTable(iptBenchFilterSpec, false), false)
	if !ib.runFwd() {
		b.Fatal("SYN dropped")
	}
	ib.b, ib.nhl, ib.thl = iptBuild(&iptFlow{proto: header.TCPProtocolNumber, src: iptV4.remotes[0], dst: iptV4.remotes[3], sport: 40000, dport: 80, tcpFlags: header.TCPFlagAck, seq: 101, payload: make([]byte, 64)})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !ib.runFwd() {
			b.Fatal("dropped")
		}
	}
}

// BenchmarkIptablesConntrackLookup looks up one of 1024 UDP connections.
func BenchmarkIptablesConntrackLookup(b *testing.B) {
	seed := uint32(1)
	ct := stack.NewConnTrack(faketime.NewManualClock(), &iptRNG{s: splitMixSource{s: 9}}, &seed)
	var pkts []*stack.PacketBuffer
	for i := 0; i < 1024; i++ {
		p, nhl, thl := iptBuild(&iptFlow{proto: header.UDPProtocolNumber, src: iptV4.remotes[i%5], dst: iptV4.locals[i%2], sport: uint16(1000 + i), dport: 53, payload: make([]byte, 16)})
		pkt := iptBenchPacket(p, nhl, thl)
		ct.GetConnAndUpdatePkt(pkt, false)
		pkts = append(pkts, pkt)
	}
	pkt := pkts[517]
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ct.GetConnAndUpdatePkt(pkt, false)
	}
	if !pkt.IsConnTrackConfigured() {
		b.Fatal("not tracked")
	}
}

type iptRNG struct{ s splitMixSource }

func (r *iptRNG) Uint32() uint32 { return uint32(r.s.Int63() >> 31) }

// BenchmarkIptablesGROEnqueue coalesces a flow of 64 MSS-sized TCP segments
// and flushes them.
func BenchmarkIptablesGROEnqueue(b *testing.B) {
	segs := groBenchSegments()
	var d groSink
	var g gro.GRO
	g.Init(true)
	g.Dispatcher = &d
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, s := range segs {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(s)})
			pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
			pkt.RXChecksumValidated = true
			g.Enqueue(pkt)
			pkt.DecRef()
		}
		g.Flush()
	}
	if d.n == 0 || !bytes.Equal(segs[0][:12], segs[1][:12]) {
		b.Fatal("no output")
	}
}
