package main

// Go side of the pkg/xdp ring benchmarks. The rings live in Go memory, set
// up as in golden_xdp.go. C# twins: bench/Gvx.Benchmarks/XdpBench.cs.

import (
	"encoding/binary"
	"math/rand/v2"
	"reflect"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	xdplink "z.gfire.dev/gvx/pkg/tcpip/link/xdp"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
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

// xdpWordOffset returns the offset in the queue memory of its shared word
// field name.
func xdpWordOffset(q any, name string) int {
	mem := xdpField(q, "mem").Bytes()
	p := xdpField(q, name).Pointer()
	return int(p - uintptr(unsafe.Pointer(&mem[0])))
}

// BenchmarkXdpLinkWrite writes one 64-byte packet through a real AF_XDP
// endpoint (unbound) and completes it as the kernel would.
func BenchmarkXdpLinkWrite(b *testing.B) {
	fd, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW, 0)
	if err != nil {
		b.Skipf("AF_XDP socket: %v", err)
	}
	defer unix.Close(fd)
	ep, err := xdplink.New(&xdplink.Options{FD: fd, Address: lnkMACs[0]})
	if err != nil {
		b.Skipf("xdp.New: %v", err)
	}
	defer ep.Close()
	cb := (*xdp.ControlBlock)(unsafe.Pointer(reflect.ValueOf(ep).Elem().FieldByName("control").Pointer()))
	txm := xdpField(&cb.TX, "mem").Bytes()
	crm := xdpField(&cb.Completion, "mem").Bytes()
	txCons := xdpWordOffset(&cb.TX, "consumer")
	crProd := xdpWordOffset(&cb.Completion, "producer")
	txDesc := int(uintptr(xdpField(&cb.TX, "ring").Pointer()) - uintptr(unsafe.Pointer(&txm[0])))
	crDesc := int(uintptr(xdpField(&cb.Completion, "ring").Pointer()) - uintptr(unsafe.Pointer(&crm[0])))
	mask := uint32(xdpField(&cb.TX, "mask").Uint())
	pkt := lnkNewPkt(header.IPv4ProtocolNumber, lnkBenchPayload, lnkMACs[0], lnkMACs[1], tcpip.Address{})
	ep.AddHeader(pkt)
	var l stack.PacketBufferList
	l.PushBack(pkt)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ep.WritePackets(l); err != nil {
			b.Fatal(err)
		}
		tc := binary.LittleEndian.Uint32(txm[txCons:])
		addr := binary.LittleEndian.Uint64(txm[txDesc+int(tc&mask)*16:])
		binary.LittleEndian.PutUint32(txm[txCons:], tc+1)
		cp := binary.LittleEndian.Uint32(crm[crProd:])
		binary.LittleEndian.PutUint64(crm[crDesc+int(cp&mask)*8:], addr)
		binary.LittleEndian.PutUint32(crm[crProd:], cp+1)
	}
	l.Reset()
}
