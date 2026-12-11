//go:build ignore

// This file is not part of the oracle build. oracle/golden_xdplink.go copies
// it next to the sources of .references/pkg/tcpip/link/xdp into a temporary
// main package, so it can build the unexported endpoint.
//
// link.txt, one run per scenario:
//
//	run <nframes> <ndesc> <fr> <rx> <tx> <cr>
//	<op> <args> => <result> | <state>
//	closed <error type>
//	end
//
// Ops:
//
//	write <R.h.proto.c1/c2/...>,...   WritePackets of fresh packets: R reserved
//	                                   header bytes, an h-byte network header, the
//	                                   protocol, and payload views of sizes ci
//	ktx <n>                           the kernel sends up to n TX descriptors;
//	                                   the result lists addr.len.fnv of each frame
//	krx <off.len.type>,...            the kernel fills frames from the fill ring
//	                                   and posts them to the RX ring; the result
//	                                   lists the delivered packets
//
// The dispatcher polls the read end of a pipe. The driver writes a byte to
// wake it after krx, waits until the RX ring is consumed, and reads the byte
// back. Closing the write end makes the poll report POLLHUP, which ends the
// dispatcher with ErrConnectionReset.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/stopfd"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/xdp"
)

func xlField(p any, name string) reflect.Value {
	f := reflect.ValueOf(p).Elem().FieldByName(name)
	if !f.IsValid() {
		panic("no field " + name)
	}
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

type xlRing struct {
	mem               []byte
	prod, cons, flags int
	descSize          int
}

const xlDesc = 64

func (q *xlRing) word(off int) uint32       { return binary.LittleEndian.Uint32(q.mem[off:]) }
func (q *xlRing) setWord(off int, v uint32) { binary.LittleEndian.PutUint32(q.mem[off:], v) }
func (q *xlRing) at(i, mask uint32) []byte  { return q.mem[xlDesc+int(i&mask)*q.descSize:] }

// atomicWord returns the shared word at off for loads and stores that race
// with the dispatcher.
func (q *xlRing) atomicWord(off int) *atomicbitops.Uint32 {
	return (*atomicbitops.Uint32)(unsafe.Pointer(&q.mem[off]))
}

func xlNewRing(r *rand.Rand, n, descSize int) *xlRing {
	perm := r.Perm(16)
	return &xlRing{mem: make([]byte, xlDesc+n*descSize), prod: perm[0] * 4, cons: perm[1] * 4, flags: perm[2] * 4, descSize: descSize}
}

func xlSetQueue(q any, ring *xlRing, n uint32, cachedConsumer, loadCached bool) {
	xlField(q, "mem").Set(reflect.ValueOf(ring.mem))
	xlField(q, "mask").SetUint(uint64(n - 1))
	if cachedConsumer {
		xlField(q, "cachedConsumer").SetUint(uint64(n))
	}
	rf := xlField(q, "ring")
	rf.Set(reflect.SliceAt(rf.Type().Elem(), unsafe.Pointer(&ring.mem[xlDesc]), int(n)))
	xlField(q, "producer").Set(reflect.ValueOf(ring.atomicWord(ring.prod)))
	xlField(q, "consumer").Set(reflect.ValueOf(ring.atomicWord(ring.cons)))
	xlField(q, "flags").Set(reflect.ValueOf(ring.atomicWord(ring.flags)))
	if loadCached {
		xlField(q, "cachedProducer").SetUint(uint64(ring.word(ring.prod)))
		xlField(q, "cachedConsumer").SetUint(uint64(ring.word(ring.cons)))
	}
}

func xlCached(q any) string {
	v := reflect.ValueOf(q).Elem()
	return fmt.Sprintf("%d %d", v.FieldByName("cachedProducer").Uint(), v.FieldByName("cachedConsumer").Uint())
}

func xlFnv(h uint64, b []byte) uint64 {
	for _, c := range b {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return h
}

const xlFnvInit = uint64(14695981039346656037)

// xlSink records delivered packets.
type xlSink struct {
	mu  sync.Mutex
	got []string
}

func (s *xlSink) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	data := pkt.Data().AsRange().ToSlice()
	line := fmt.Sprintf("%d.%d.%x.%d.%016x", proto, pkt.Size(), pkt.LinkHeader().Slice(), len(data), xlFnv(xlFnvInit, data))
	s.mu.Lock()
	s.got = append(s.got, line)
	s.mu.Unlock()
}

func (s *xlSink) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func (s *xlSink) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.got
	s.got = nil
	return g
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(0x78646c6b, 2))
	for run := 0; run < 30; run++ {
		xlRun(w, r, run)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

var (
	xlMacA = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	xlMacB = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
)

func xlRun(w *bufio.Writer, r *rand.Rand, run int) {
	const frameSize = 2048
	nframes := uint32(8 + r.IntN(40))
	ndesc := uint32(4) << r.IntN(4)
	fr := xlNewRing(r, int(ndesc), 8)
	rx := xlNewRing(r, int(ndesc), 16)
	tx := xlNewRing(r, int(ndesc), 16)
	cr := xlNewRing(r, int(ndesc), 8)
	rings := []*xlRing{fr, rx, tx, cr}
	umemMem := make([]byte, nframes*frameSize)

	cb := &xdp.ControlBlock{}
	addrs := make([]uint64, nframes)
	for i := range addrs {
		addrs[i] = uint64(i) * frameSize
	}
	xlField(&cb.UMEM, "mem").Set(reflect.ValueOf(umemMem))
	xlField(&cb.UMEM, "frameAddresses").Set(reflect.ValueOf(addrs))
	xlField(&cb.UMEM, "nFreeFrames").SetUint(uint64(nframes))
	xlField(&cb.UMEM, "frameMask").SetUint(^uint64(frameSize - 1))
	xlSetQueue(&cb.Fill, fr, ndesc, true, false)
	xlSetQueue(&cb.Completion, cr, ndesc, false, true)
	xlSetQueue(&cb.RX, rx, ndesc, false, true)
	xlSetQueue(&cb.TX, tx, ndesc, true, false)

	offs := ""
	for _, q := range rings {
		offs += fmt.Sprintf(" %d.%d.%d", q.prod, q.cons, q.flags)
	}
	fmt.Fprintf(w, "run %d %d%s\n", nframes, ndesc, offs)

	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		panic(err)
	}
	sfd, err := stopfd.New()
	if err != nil {
		panic(err)
	}
	closedCh := make(chan string, 1)
	ep := &endpoint{
		fd:      p[0],
		caps:    stack.CapabilityResolutionRequired,
		control: cb,
		stopFD:  sfd,
		addr:    xlMacA,
		closed: func(e tcpip.Error) {
			closedCh <- strings.TrimPrefix(fmt.Sprintf("%T", e), "*tcpip.")
		},
	}
	// As New does.
	cb.UMEM.Lock()
	cb.Fill.FillAll(&cb.UMEM)
	cb.UMEM.Unlock()
	sink := &xlSink{}
	ep.Attach(sink)

	state := func() string {
		h := xlFnvInit
		for _, q := range rings {
			h = xlFnv(h, q.mem)
		}
		h = xlFnv(h, umemMem)
		var b [8]byte
		for _, a := range addrs {
			binary.LittleEndian.PutUint64(b[:], a)
			h = xlFnv(h, b[:])
		}
		return fmt.Sprintf("%s %s %s %s %d %016x", xlCached(&cb.Fill), xlCached(&cb.RX), xlCached(&cb.TX), xlCached(&cb.Completion),
			xlField(&cb.UMEM, "nFreeFrames").Uint(), h)
	}
	mask := ndesc - 1
	seq := byte(run)
	next := func() byte { seq++; return seq }
	for op := 0; op < 60; op++ {
		var line string
		switch k := r.IntN(6); {
		case k < 2:
			n := r.IntN(6)
			if r.IntN(10) == 0 {
				n = 0
			}
			var pkts stack.PacketBufferList
			specs := make([]string, n)
			for j := 0; j < n; j++ {
				h := r.IntN(41)
				extra := r.IntN(21)
				resv := 14 + h + extra
				proto := []tcpip.NetworkProtocolNumber{0x0800, 0x86dd, 0x0806, tcpip.NetworkProtocolNumber(r.Uint32N(0x10000))}[r.IntN(4)]
				room := frameSize - 14 - h
				nc := r.IntN(4)
				var sizes []string
				var buf buffer.Buffer
				for c := 0; c < nc; c++ {
					sz := r.IntN(room/(nc-c) + 1)
					if r.IntN(3) == 0 {
						sz = r.IntN(40)
					}
					if sz > room {
						sz = room
					}
					room -= sz
					b := make([]byte, sz)
					for i := range b {
						b[i] = next()
					}
					buf.Append(buffer.NewViewWithData(b))
					sizes = append(sizes, fmt.Sprint(sz))
				}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: resv, Payload: buf})
				if h > 0 {
					nh := pkt.NetworkHeader().Push(h)
					for i := range nh {
						nh[i] = next()
					}
				}
				pkt.NetworkProtocolNumber = proto
				pkt.EgressRoute.LocalLinkAddress = xlMacA
				pkt.EgressRoute.RemoteLinkAddress = xlMacB
				ep.AddHeader(pkt)
				pkts.PushBack(pkt)
				if len(sizes) == 0 {
					sizes = []string{"-"}
				}
				specs[j] = fmt.Sprintf("%d.%d.%d.%s", resv, h, proto, strings.Join(sizes, "/"))
			}
			got, terr := ep.WritePackets(pkts)
			pkts.DecRef()
			res := "ok"
			if terr != nil {
				res = strings.TrimPrefix(fmt.Sprintf("%T", terr), "*tcpip.")
			}
			spec := strings.Join(specs, ",")
			if spec == "" {
				spec = "-"
			}
			line = fmt.Sprintf("write %s => %d %s", spec, got, res)
		case k < 4:
			n := 1 + r.IntN(8)
			var sent []string
			for j := 0; j < n; j++ {
				tp, tc := tx.word(tx.prod), tx.word(tx.cons)
				cp, cc := cr.word(cr.prod), cr.word(cr.cons)
				if tp == tc || cp-cc >= ndesc {
					break
				}
				d := tx.at(tc, mask)
				addr := binary.LittleEndian.Uint64(d)
				l := binary.LittleEndian.Uint32(d[8:])
				sent = append(sent, fmt.Sprintf("%d.%d.%016x", addr, l, xlFnv(xlFnvInit, umemMem[addr:addr+uint64(l)])))
				binary.LittleEndian.PutUint64(cr.at(cp, mask), addr)
				tx.setWord(tx.cons, tc+1)
				cr.setWord(cr.prod, cp+1)
			}
			if len(sent) == 0 {
				sent = []string{"-"}
			}
			line = fmt.Sprintf("ktx %d => %s", n, strings.Join(sent, ","))
		default:
			n := 1 + r.IntN(6)
			specs := make([]string, n)
			type pk struct {
				off, l uint32
				typ    uint16
			}
			pks := make([]pk, n)
			for j := range pks {
				off := uint32(r.IntN(257))
				l := uint32(14 + r.IntN(frameSize-14-int(off)+1))
				typ := []uint16{0x0800, 0x86dd, 0x0806, uint16(r.Uint32N(0x10000))}[r.IntN(4)]
				pks[j] = pk{off, l, typ}
				specs[j] = fmt.Sprintf("%d.%d.%d", off, l, typ)
			}
			// Fill frames and descriptors, then publish the RX producer once,
			// so the dispatcher never runs while the model reads the fill ring.
			rp := rx.word(rx.prod)
			moved := 0
			for _, p := range pks {
				fp, fc := fr.word(fr.prod), fr.word(fr.cons)
				if fp == fc || rp-rx.word(rx.cons) >= ndesc {
					break
				}
				addr := binary.LittleEndian.Uint64(fr.at(fc, mask)) &^ (frameSize - 1)
				frame := umemMem[addr+uint64(p.off) : addr+uint64(p.off)+uint64(p.l)]
				copy(frame, xlMacA)
				copy(frame[6:], xlMacB)
				binary.BigEndian.PutUint16(frame[12:], p.typ)
				for i := 14; i < len(frame); i++ {
					frame[i] = next()
				}
				d := rx.at(rp, mask)
				binary.LittleEndian.PutUint64(d, addr+uint64(p.off))
				binary.LittleEndian.PutUint32(d[8:], p.l)
				binary.LittleEndian.PutUint32(d[12:], 0)
				fr.atomicWord(fr.cons).Store(fc + 1)
				rp++
				moved++
			}
			var got []string
			if moved > 0 {
				rx.atomicWord(rx.prod).Store(rp)
				if _, err := unix.Write(p[1], []byte{1}); err != nil {
					panic(err)
				}
				deadline := time.Now().Add(time.Minute)
				for rx.atomicWord(rx.cons).Load() != rp {
					if time.Now().After(deadline) {
						panic("xdp link golden: dispatcher stalled")
					}
					time.Sleep(50 * time.Microsecond)
				}
				var b [1]byte
				for {
					if _, err := unix.Read(p[0], b[:]); err != unix.EINTR {
						if err != nil {
							panic(err)
						}
						break
					}
				}
				got = sink.take()
			}
			if len(got) == 0 {
				got = []string{"-"}
			}
			line = fmt.Sprintf("krx %s => %d %s", strings.Join(specs, ","), moved, strings.Join(got, ","))
		}
		fmt.Fprintf(w, "%s | %s\n", line, state())
	}
	unix.Close(p[1])
	fmt.Fprintf(w, "closed %s\n", <-closedCh)
	ep.Wait()
	unix.Close(p[0])
	sfd.Close()
	fmt.Fprintf(w, "end\n")
}
