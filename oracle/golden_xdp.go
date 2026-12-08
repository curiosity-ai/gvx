package main

// Golden data for pkg/xdp. tests/Gvx.Tests/XdpGoldenTests.cs replays it.
//
// rings.txt drives a real xdp.ControlBlock whose four rings and UMEM live in
// Go byte slices instead of kernel mappings. The queue setup that
// NewFromSocket and the unexported init methods do is reproduced with
// reflect, since it needs a socket. A test-side kernel model moves
// descriptors between the rings by writing the shared words, as the kernel
// does. Every input the driver draws is printed, so the C# replay needs no
// random source.
//
//	run <nframes> <framesize> <ndesc> <rxbase> <cqbase> <offsets...>
//	<op> <args> => <result> | <state>
//	end
//
// The state is the cached producer and consumer of the fill, RX, TX, and
// completion queues, the free frame count, and an FNV-1a hash over the four
// ring memories, the UMEM, and the frame address stack.
//
// pin.txt lists the pinned eBPF object paths of pin.go for several names.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/xdp"
)

func init() { registerGolden("xdp", goldenXdp) }

func goldenXdp(dir string) error {
	if err := createText(filepath.Join(dir, "pin.txt"), xdpPinVectors); err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(0x78647020, 1))
	return createText(filepath.Join(dir, "rings.txt"), func(w *bufio.Writer) { xdpRings(w, r) })
}

func xdpPinVectors(w *bufio.Writer) {
	for _, n := range []string{"eth0", "", "veth-a.1", "../x", "a/b", "/abs", "x/../../y", ".", "lo//"} {
		fmt.Fprintf(w, "%q %q %q %q %q %q %q %q %q %q %q %q\n", n,
			xdp.RedirectPinDir(n), xdp.RedirectMapPath(n), xdp.RedirectProgramPath(n), xdp.RedirectLinkPath(n),
			xdp.TunnelPinDir(n), xdp.TunnelHostMapPath(n), xdp.TunnelHostProgramPath(n), xdp.TunnelHostLinkPath(n),
			xdp.TunnelVethMapPath(n), xdp.TunnelVethProgramPath(n), xdp.TunnelVethLinkPath(n))
	}
}

// xdpField returns a settable view of the unexported field name of the
// struct that p points to.
func xdpField(p any, name string) reflect.Value {
	f := reflect.ValueOf(p).Elem().FieldByName(name)
	if !f.IsValid() {
		panic("no field " + name)
	}
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

// xdpRing describes one ring's memory and field offsets.
type xdpRing struct {
	mem                     []byte
	prod, cons, flags, desc int
	descSize                int
}

func (q *xdpRing) word(off int) uint32       { return binary.LittleEndian.Uint32(q.mem[off:]) }
func (q *xdpRing) setWord(off int, v uint32) { binary.LittleEndian.PutUint32(q.mem[off:], v) }
func (q *xdpRing) u64(i uint32, mask uint32) uint64 {
	return binary.LittleEndian.Uint64(q.mem[q.desc+int(i&mask)*q.descSize:])
}
func (q *xdpRing) setU64(i uint32, mask uint32, v uint64) {
	binary.LittleEndian.PutUint64(q.mem[q.desc+int(i&mask)*q.descSize:], v)
}
func (q *xdpRing) setDesc(i, mask uint32, addr uint64, l, opt uint32) {
	o := q.desc + int(i&mask)*q.descSize
	binary.LittleEndian.PutUint64(q.mem[o:], addr)
	binary.LittleEndian.PutUint32(q.mem[o+8:], l)
	binary.LittleEndian.PutUint32(q.mem[o+12:], opt)
}

// xdpNewRing picks distinct word offsets in a 64-byte header.
func xdpNewRing(r *rand.Rand, n, descSize int) *xdpRing {
	perm := r.Perm(16)
	return &xdpRing{
		mem:  make([]byte, 64+n*descSize),
		prod: perm[0] * 4, cons: perm[1] * 4, flags: perm[2] * 4, desc: 64,
		descSize: descSize,
	}
}

// xdpSetQueue does what NewFromSocket and init do for one queue.
func xdpSetQueue(q any, ring *xdpRing, n uint32, cachedConsumer bool, loadCached bool) {
	xdpField(q, "mem").Set(reflect.ValueOf(ring.mem))
	xdpField(q, "mask").SetUint(uint64(n - 1))
	if cachedConsumer {
		xdpField(q, "cachedConsumer").SetUint(uint64(n))
	}
	rf := xdpField(q, "ring")
	rf.Set(reflect.SliceAt(rf.Type().Elem(), unsafe.Pointer(&ring.mem[ring.desc]), int(n)))
	xdpField(q, "producer").Set(reflect.ValueOf((*atomicbitops.Uint32)(unsafe.Pointer(&ring.mem[ring.prod]))))
	xdpField(q, "consumer").Set(reflect.ValueOf((*atomicbitops.Uint32)(unsafe.Pointer(&ring.mem[ring.cons]))))
	xdpField(q, "flags").Set(reflect.ValueOf((*atomicbitops.Uint32)(unsafe.Pointer(&ring.mem[ring.flags]))))
	if loadCached {
		xdpField(q, "cachedProducer").SetUint(uint64(ring.word(ring.prod)))
		xdpField(q, "cachedConsumer").SetUint(uint64(ring.word(ring.cons)))
	}
}

func xdpCached(q any) string {
	v := reflect.ValueOf(q).Elem()
	return fmt.Sprintf("%d %d", v.FieldByName("cachedProducer").Uint(), v.FieldByName("cachedConsumer").Uint())
}

// xdpTry runs f and returns "panic" if it panics.
func xdpTry(f func() string) (s string) {
	defer func() {
		if recover() != nil {
			s = "panic"
		}
	}()
	return f()
}

func xdpRings(w *bufio.Writer, r *rand.Rand) {
	for run := 0; run < 40; run++ {
		nframes := uint32(4 + r.IntN(40))
		frameSize := uint32(2048 << r.IntN(2))
		ndesc := uint32(4) << r.IntN(4)
		var rxBase, cqBase uint32
		if r.IntN(2) == 0 {
			rxBase = ^uint32(0) - uint32(r.IntN(40))
			cqBase = ^uint32(0) - uint32(r.IntN(40))
		}
		fr := xdpNewRing(r, int(ndesc), 8)
		rx := xdpNewRing(r, int(ndesc), 16)
		tx := xdpNewRing(r, int(ndesc), 16)
		cr := xdpNewRing(r, int(ndesc), 8)
		for _, q := range []*xdpRing{rx} {
			q.setWord(q.prod, rxBase)
			q.setWord(q.cons, rxBase)
		}
		cr.setWord(cr.prod, cqBase)
		cr.setWord(cr.cons, cqBase)
		umemMem := make([]byte, nframes*frameSize)
		sockfd := ^uint32(0)

		var cb xdp.ControlBlock
		xdpField(&cb.UMEM, "mem").Set(reflect.ValueOf(umemMem))
		xdpField(&cb.UMEM, "sockfd").SetUint(uint64(sockfd))
		addrs := make([]uint64, nframes)
		for i := range addrs {
			addrs[i] = uint64(i) * uint64(frameSize)
		}
		xdpField(&cb.UMEM, "frameAddresses").Set(reflect.ValueOf(addrs))
		xdpField(&cb.UMEM, "nFreeFrames").SetUint(uint64(nframes))
		xdpField(&cb.UMEM, "frameMask").SetUint(^(uint64(frameSize) - 1))
		xdpSetQueue(&cb.Fill, fr, ndesc, true, false)
		xdpSetQueue(&cb.Completion, cr, ndesc, false, true)
		xdpSetQueue(&cb.RX, rx, ndesc, false, true)
		xdpSetQueue(&cb.TX, tx, ndesc, true, false)
		xdpField(&cb.TX, "sockfd").SetUint(uint64(sockfd))

		rings := []*xdpRing{fr, rx, tx, cr}
		offs := ""
		for _, q := range rings {
			offs += fmt.Sprintf(" %d.%d.%d", q.prod, q.cons, q.flags)
		}
		fmt.Fprintf(w, "run %d %d %d %d %d%s\n", nframes, frameSize, ndesc, rxBase, cqBase, offs)

		nfree := func() uint32 { return uint32(xdpField(&cb.UMEM, "nFreeFrames").Uint()) }
		state := func() string {
			h := uint64(14695981039346656037)
			mix := func(b []byte) {
				for _, c := range b {
					h ^= uint64(c)
					h *= 1099511628211
				}
			}
			for _, q := range rings {
				mix(q.mem)
			}
			mix(umemMem)
			var b [8]byte
			for _, a := range addrs {
				binary.LittleEndian.PutUint64(b[:], a)
				mix(b[:])
			}
			return fmt.Sprintf("%s %s %s %s %d %016x", xdpCached(&cb.Fill), xdpCached(&cb.RX), xdpCached(&cb.TX), xdpCached(&cb.Completion), nfree(), h)
		}
		descType := xdpField(&cb.TX, "ring").Type().Elem()
		mkDesc := func(addr uint64, l, opt uint32) reflect.Value {
			d := reflect.New(descType).Elem()
			d.FieldByName("Addr").SetUint(addr)
			d.FieldByName("Len").SetUint(uint64(l))
			d.FieldByName("Options").SetUint(uint64(opt))
			return d
		}
		mask := ndesc - 1
		seq := byte(run)
		// validAddr returns a frame address plus an in-frame offset.
		validAddr := func() uint64 {
			return uint64(r.IntN(int(nframes)))*uint64(frameSize) + uint64(r.IntN(int(frameSize)))
		}

		done := false
		for op := 0; op < 150 && !done; op++ {
			var line string
			switch k := r.IntN(23); k {
			case 0, 1:
				cb.UMEM.Lock()
				cb.Fill.FillAll(&cb.UMEM)
				cb.UMEM.Unlock()
				line = "fillall => ok"
			case 2:
				cb.Fill.Notify()
				line = "fnotify => ok"
			case 3:
				i, a := r.Uint32(), validAddr()
				if r.IntN(4) == 0 {
					a = r.Uint64()
				}
				cb.Fill.Set(i, a)
				line = fmt.Sprintf("fset %d %d => ok", i, a)
			case 4, 5:
				// Kernel: move fill entries to the RX ring as packets.
				n := 1 + r.IntN(6)
				spec := make([]string, n)
				type pkt struct{ off, l uint32 }
				pkts := make([]pkt, n)
				for j := range pkts {
					l := uint32(r.IntN(int(frameSize) + 1))
					off := uint32(r.IntN(int(frameSize-l) + 1))
					pkts[j] = pkt{off, l}
					spec[j] = fmt.Sprintf("%d.%d", off, l)
				}
				moved := 0
				for _, p := range pkts {
					fp, fc := fr.word(fr.prod), fr.word(fr.cons)
					rp, rc := rx.word(rx.prod), rx.word(rx.cons)
					if fp == fc || rp-rc >= ndesc {
						break
					}
					addr := fr.u64(fc, mask) & ^(uint64(frameSize) - 1)
					// Stray fill addresses (fset) may point outside the UMEM.
					for b := uint64(0); b < uint64(p.l); b++ {
						seq++
						if a := addr + uint64(p.off) + b; a < uint64(len(umemMem)) {
							umemMem[a] = seq
						}
					}
					rx.setDesc(rp, mask, addr+uint64(p.off), p.l, 0)
					fr.setWord(fr.cons, fc+1)
					rx.setWord(rx.prod, rp+1)
					moved++
				}
				line = fmt.Sprintf("krx %s => %d", strings.Join(spec, ","), moved)
			case 6, 7:
				n, idx := cb.RX.Peek()
				line = fmt.Sprintf("rxpeek => %d %d", n, idx)
			case 8:
				i := r.Uint32()
				d := cb.RX.Get(i)
				line = fmt.Sprintf("rxget %d => %d %d %d", i, d.Addr, d.Len, d.Options)
			case 9:
				n := uint32(r.IntN(4))
				cb.RX.Release(n)
				line = fmt.Sprintf("rxrelease %d => ok", n)
			case 10:
				var addr uint64
				var l uint32
				switch r.IntN(4) {
				case 0:
					addr, l = r.Uint64N(uint64(len(umemMem))+4096), r.Uint32N(5000)
				default:
					addr = validAddr()
					l = r.Uint32N(uint32(frameSize) + 1)
				}
				d := mkDesc(addr, l, 0)
				line = fmt.Sprintf("umemget %d %d => %s", addr, l, xdpTry(func() string {
					b := reflect.ValueOf(&cb.UMEM).MethodByName("Get").Call([]reflect.Value{d})[0].Bytes()
					h := uint64(14695981039346656037)
					for _, c := range b {
						h ^= uint64(c)
						h *= 1099511628211
					}
					return fmt.Sprintf("%d %016x", len(b), h)
				}))
			case 11, 12:
				n := uint32(r.IntN(5))
				cb.UMEM.Lock()
				got, idx := cb.TX.Reserve(&cb.UMEM, n)
				cb.UMEM.Unlock()
				line = fmt.Sprintf("txreserve %d => %d %d", n, got, idx)
			case 13:
				i, addr, l, opt := r.Uint32(), validAddr(), r.Uint32N(4097), r.Uint32N(2)
				reflect.ValueOf(&cb.TX).MethodByName("Set").Call([]reflect.Value{reflect.ValueOf(i), mkDesc(addr, l, opt)})
				line = fmt.Sprintf("txset %d %d %d %d => ok", i, addr, l, opt)
			case 14:
				cb.TX.Notify()
				line = "txnotify => ok"
			case 15:
				// Kernel: complete TX descriptors into the completion ring.
				n := 1 + r.IntN(6)
				moved := 0
				for j := 0; j < n; j++ {
					tp, tc := tx.word(tx.prod), tx.word(tx.cons)
					cp, cc := cr.word(cr.prod), cr.word(cr.cons)
					if tp == tc || cp-cc >= ndesc {
						break
					}
					cr.setU64(cp, mask, tx.u64(tc, mask))
					tx.setWord(tx.cons, tc+1)
					cr.setWord(cr.prod, cp+1)
					moved++
				}
				line = fmt.Sprintf("ktx %d => %d", n, moved)
			case 16:
				n, idx := cb.Completion.Peek()
				line = fmt.Sprintf("cqpeek => %d %d", n, idx)
			case 17:
				i := r.Uint32()
				line = fmt.Sprintf("cqget %d => %d", i, cb.Completion.Get(i))
			case 18:
				n := uint32(r.IntN(4))
				cb.Completion.Release(n)
				line = fmt.Sprintf("cqrelease %d => ok", n)
			case 19:
				line = "cqfreeall => " + xdpTry(func() string {
					cb.UMEM.Lock()
					defer cb.UMEM.Unlock()
					cb.Completion.FreeAll(&cb.UMEM)
					return "ok"
				})
				done = line != "cqfreeall => ok"
			case 20:
				if nfree() == 0 && r.IntN(4) != 0 {
					line = "alloc skip => ok"
					break
				}
				line = "alloc => " + xdpTry(func() string {
					return fmt.Sprint(cb.UMEM.AllocFrame())
				})
				done = nfree() == ^uint32(0)
			case 21:
				a := validAddr()
				line = fmt.Sprintf("free %d => %s", a, xdpTry(func() string {
					cb.UMEM.FreeFrame(a)
					return "ok"
				}))
			case 22:
				q, v := r.IntN(4), uint32(r.IntN(2))
				rings[q].setWord(rings[q].flags, v)
				line = fmt.Sprintf("kflags %d %d => ok", q, v)
			}
			fmt.Fprintf(w, "%s | %s\n", line, state())
		}
		fmt.Fprintf(w, "end\n")
	}
}
