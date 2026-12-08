//go:build ignore

// Emitter for the golden data of pkg/tcpip/network/internal/fragmentation.
// oracle/golden_fragmentation.go copies it next to the package sources into a
// temporary main package (runPackageShadow), because the oracle cannot import
// an internal package. tests/Gvx.Tests/FragmentationTests.cs replays it.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func hexOf(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return fmt.Sprintf("%x", b)
}

func randBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	return b
}

type toLog struct{ log *[]string }

func (t *toLog) OnReassemblyTimeout(pkt *stack.PacketBuffer) {
	if pkt == nil {
		*t.log = append(*t.log, "to:nil")
		return
	}
	*t.log = append(*t.log, "to:"+hexOf(pkt.Data().AsRange().ToSlice()))
}

var fragIDs = []FragmentID{
	{Source: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Destination: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), ID: 1, Protocol: 17},
	{Source: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Destination: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), ID: 2, Protocol: 17},
	{Source: tcpip.AddrFrom4([4]byte{10, 0, 0, 3}), Destination: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), ID: 1, Protocol: 6},
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	r := rand.New(rand.NewPCG(600, 17))
	fmt.Fprintf(w, "fsize => %d\n", stack.PacketBufferStructSize)
	for sc := 0; sc < 200; sc++ {
		var log []string
		clock := faketime.NewManualClock()
		bs := []uint16{0, 1, 8, 8}[r.IntN(4)]
		high := []int{1500, 3000, 1 << 20}[r.IntN(3)]
		low := []int{500, 1 << 19, 5000}[r.IntN(3)]
		timeout := []time.Duration{time.Second, 30 * time.Second}[r.IntN(2)]
		var handler TimeoutHandler
		if r.IntN(4) != 0 {
			handler = &toLog{log: &log}
		}
		fr := NewFragmentation(bs, high, low, timeout, clock, handler)
		fmt.Fprintf(w, "fnew %d %d %d %d %t => ok\n", bs, high, low, timeout, handler != nil)
		for k := 0; k < 30; k++ {
			var line string
			switch op := r.IntN(12); {
			case op < 8:
				idi := r.IntN(len(fragIDs))
				first := uint16([]int{0, 0, 8, 16, 24, 3, 40}[r.IntN(7)])
				size := []int{8, 8, 16, 5, 24, 0}[r.IntN(6)]
				last := first + uint16(size) - 1
				if r.IntN(10) == 0 {
					last = first - 1
				}
				more := r.IntN(3) != 0
				proto := uint8(r.IntN(3))
				n := size
				if r.IntN(12) == 0 {
					n++
				}
				payload := randBytes(r, n)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
				res, p, done, err := fr.Process(fragIDs[idi], first, last, more, proto, pkt)
				pkt.DecRef()
				out := "nil"
				if err != nil {
					out = err.Error()
				}
				if res != nil {
					out += " " + hexOf(res.Data().AsRange().ToSlice())
					res.DecRef()
				}
				line = fmt.Sprintf("fproc %d %d %d %t %d %s => %s %d %t", idi, first, last, more, proto, hexOf(payload), out, p, done)
			case op < 10:
				d := []time.Duration{0, 500 * time.Millisecond, time.Second, 10 * time.Second, 31 * time.Second}[r.IntN(5)]
				clock.Advance(d)
				line = fmt.Sprintf("fadvance %d => ok", d)
			case op < 11:
				if r.IntN(4) != 0 {
					continue
				}
				fr.Release()
				line = "frelease => ok"
			default:
				th := r.IntN(3) * 4
				data := r.IntN(40)
				plen := uint32([]int{8, 16, 24, 1}[r.IntN(4)])
				reserve := r.IntN(30)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: th, Payload: buffer.MakeWithData(randBytes(r, data))})
				pkt.Mark = uint32(r.IntN(3))
				copy(pkt.TransportHeader().Push(th), randBytes(r, th))
				pf := MakePacketFragmenter(pkt, plen, reserve)
				var frags []string
				frags = append(frags, fmt.Sprintf("%d", pf.RemainingFragmentCount()))
				for pf.RemainingFragmentCount() > 0 {
					fp, off, copied, more := pf.BuildNextFragment()
					frags = append(frags, fmt.Sprintf("%d/%d/%t/%d/%d/%s", off, copied, more, fp.AvailableHeaderBytes(), fp.Mark, hexOf(fp.Data().AsRange().ToSlice())))
					fp.DecRef()
				}
				pf.Release()
				all := hexOf(pkt.TransportHeader().Slice()) + ":" + hexOf(pkt.Data().AsRange().ToSlice())
				line = fmt.Sprintf("fsplit %d %d %d %d %d %s => %s", th, data, plen, reserve, pkt.Mark, all, strings.Join(frags, ","))
				pkt.DecRef()
			}
			fmt.Fprintln(w, line)
			if len(log) > 0 {
				fmt.Fprintf(w, "flog => %s\n", strings.Join(log, ","))
				log = log[:0]
			}
		}
	}
}
