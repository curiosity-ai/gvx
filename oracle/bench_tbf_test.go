package main

// Go side of the tbf qdisc benchmark. C# twin: bench/Gvx.Benchmarks/TbfBench.cs.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/qdisc/tbf"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// tbfDiscardLower is a channel endpoint whose writes go nowhere.
type tbfDiscardLower struct{ *channel.Endpoint }

func (tbfDiscardLower) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	return pkts.Len(), nil
}

// BenchmarkTbfWrite queues 64-byte packets on a bucket that never runs dry,
// as BenchmarkLinkFifoWrite does for fifo.
func BenchmarkTbfWrite(b *testing.B) {
	d, err := tbf.New(tbfDiscardLower{channel.New(4, 1500, "")}, tcpip.NewStdClock(), 1<<40, 1<<20, 1000)
	if err != nil {
		b.Fatal(err)
	}
	defer d.Close()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		p := lnkInbound(lnkBenchPayload)
		d.WritePacket(p)
		p.DecRef()
	}
}
