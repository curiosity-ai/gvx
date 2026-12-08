package main

// Go side of the wgtun benchmark. C# twin: bench/Gvx.Benchmarks/WgtunBench.cs.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/wgtun"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// BenchmarkWgtunReadWrite sends one 64-byte packet from the stack, reads it
// from the device, and writes one 60-byte IPv4 packet into the stack.
func BenchmarkWgtunReadWrite(b *testing.B) {
	ep := channel.New(wgtun.DefaultQueueSize, 1420, "")
	ep.Attach(&lnkSink{})
	d := wgtun.New(ep, "wg0")
	defer d.Close()
	bufs := [][]byte{make([]byte, 1500)}
	sizes := make([]int, 1)
	ip4 := make([]byte, 60)
	ip4[0] = 0x45
	wbufs := [][]byte{ip4}
	var l stack.PacketBufferList
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		l.PushBack(lnkInbound(lnkBenchPayload))
		ep.WritePackets(l)
		l.Reset()
		if _, err := d.Read(bufs, sizes, 0); err != nil {
			b.Fatal(err)
		}
		if _, err := d.Write(wbufs, 0); err != nil {
			b.Fatal(err)
		}
	}
}
