package main

// Go side of the pkg/xdp ring benchmarks. The rings live in Go memory, set
// up as in golden_xdp.go. C# twins: bench/Gvx.Benchmarks/XdpBench.cs.

import (
	"encoding/binary"
	"math/rand/v2"
	"reflect"
	"testing"

	"z.gfire.dev/gvx/pkg/xdp"
)

// xdpBenchBlock returns a control block of 128 2048-byte frames with
// 64-descriptor fill and RX rings whose words sit at 0, 4, and 8.
func xdpBenchBlock() (*xdp.ControlBlock, *xdpRing, *xdpRing) {
	const n = 64
	r := rand.New(rand.NewPCG(1, 2))
	fr := xdpNewRing(r, n, 8)
	rx := xdpNewRing(r, n, 16)
	for _, q := range []*xdpRing{fr, rx} {
		q.prod, q.cons, q.flags = 0, 4, 8
	}
	cb := &xdp.ControlBlock{}
	umem := make([]byte, 128*2048)
	addrs := make([]uint64, 128)
	for i := range addrs {
		addrs[i] = uint64(i) * 2048
	}
	xdpField(&cb.UMEM, "mem").Set(reflect.ValueOf(umem))
	xdpField(&cb.UMEM, "frameAddresses").Set(reflect.ValueOf(addrs))
	xdpField(&cb.UMEM, "nFreeFrames").SetUint(128)
	xdpField(&cb.UMEM, "frameMask").SetUint(^uint64(2047))
	xdpSetQueue(&cb.Fill, fr, n, true, false)
	xdpSetQueue(&cb.RX, rx, n, false, true)
	return cb, fr, rx
}

// BenchmarkXdpRxRoundTrip refills the fill ring, moves one fill entry to the
// RX ring as the kernel would, and consumes it as the link endpoint does.
func BenchmarkXdpRxRoundTrip(b *testing.B) {
	cb, fr, rx := xdpBenchBlock()
	const mask = 63
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		cb.UMEM.Lock()
		cb.Fill.FillAll(&cb.UMEM)
		cb.UMEM.Unlock()
		fc := binary.LittleEndian.Uint32(fr.mem[4:])
		addr := fr.u64(fc, mask)
		binary.LittleEndian.PutUint32(fr.mem[4:], fc+1)
		rp := binary.LittleEndian.Uint32(rx.mem[0:])
		rx.setDesc(rp, mask, addr, 60, 0)
		binary.LittleEndian.PutUint32(rx.mem[0:], rp+1)
		n, idx := cb.RX.Peek()
		cb.UMEM.Lock()
		for j := uint32(0); j < n; j++ {
			d := cb.RX.Get(idx + j)
			_ = cb.UMEM.Get(d)
			cb.UMEM.FreeFrame(d.Addr)
		}
		cb.UMEM.Unlock()
		cb.RX.Release(n)
	}
}
