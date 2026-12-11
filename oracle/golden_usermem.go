package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("usermem", goldenUsermem) }

func usermemErr(err error) string {
	if err == nil {
		return "nil"
	}
	return fmt.Sprintf("%q", err.Error())
}

func randRanges(r *rand.Rand, size int) []hostarch.AddrRange {
	var ars []hostarch.AddrRange
	for j := r.IntN(4) + 1; j > 0; j-- {
		s := hostarch.Addr(r.IntN(size + 20))
		ars = append(ars, hostarch.AddrRange{Start: s, End: s + hostarch.Addr(r.IntN(30))})
	}
	return ars
}

func rangesString(ars []hostarch.AddrRange) string {
	s := ""
	for i, ar := range ars {
		if i > 0 {
			s += ","
		}
		s += fmt.Sprintf("%d-%d", ar.Start, ar.End)
	}
	return s
}

// goldenUsermem drives pkg/usermem through BytesIO over a 200-byte buffer.
func goldenUsermem(dir string) error {
	const size = 200
	ctx := context.Background()
	r := rand.New(rand.NewPCG(31, 32))
	fill := func() []byte {
		b := make([]byte, size)
		for i := range b {
			b[i] = byte('a' + i%26)
		}
		return b
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for i := 0; i < 120; i++ {
			buf := fill()
			for j := r.IntN(3); j > 0; j-- {
				buf[r.IntN(size)] = 0
			}
			addr := hostarch.Addr(r.IntN(size + 10))
			maxlen := r.IntN(300)
			s, err := usermem.CopyStringIn(ctx, &usermem.BytesIO{Bytes: buf}, addr, maxlen, usermem.IOOpts{})
			fmt.Fprintf(w, "str %x %d %d %x %s\n", buf, addr, maxlen, s, usermemErr(err))
		}
		for i := 0; i < 150; i++ {
			buf := fill()
			ars := randRanges(r, size)
			uio := &usermem.BytesIO{Bytes: buf}
			seq := hostarch.AddrRangeSeqFromSlice(ars)
			var n int64
			var err error
			kind := []string{"out", "in", "zero", "from", "to"}[i%5]
			out := make([]byte, r.IntN(80))
			for j := range out {
				out[j] = byte(j + 1)
			}
			switch kind {
			case "out":
				var k int
				k, err = usermem.CopyOutVec(ctx, uio, seq, out, usermem.IOOpts{})
				n = int64(k)
			case "in":
				var k int
				k, err = usermem.CopyInVec(ctx, uio, seq, out, usermem.IOOpts{})
				n = int64(k)
			case "zero":
				n, err = usermem.ZeroOutVec(ctx, uio, seq, int64(len(out)), usermem.IOOpts{})
			case "from":
				rd := safemem.BlockSeqReader{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(out))}
				n, err = uio.CopyOutFrom(ctx, seq, &rd, usermem.IOOpts{})
			case "to":
				wr := safemem.BlockSeqWriter{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(out))}
				n, err = uio.CopyInTo(ctx, seq, &wr, usermem.IOOpts{})
			}
			fmt.Fprintf(w, "vec %s %s %d %d %s %x %x\n", kind, rangesString(ars), len(out), n, usermemErr(err), buf, out)
		}
		texts := []string{"1 2 3", "  42\n", "", "   ", "-5 x 7", "2147483647 2147483648", "-2147483648", "+9", "12abc", "7 8 9 10 11 12", "0x10"}
		for i := 0; i < 40; i++ {
			buf := fill()
			t := texts[i%len(texts)]
			off := r.IntN(size - len(t))
			copy(buf[off:], t)
			ars := []hostarch.AddrRange{{Start: hostarch.Addr(off), End: hostarch.Addr(off + len(t))}}
			if i%3 == 0 && len(t) > 2 {
				ars = []hostarch.AddrRange{{Start: hostarch.Addr(off), End: hostarch.Addr(off + 2)}, {Start: hostarch.Addr(off + 2), End: hostarch.Addr(off + len(t))}}
			}
			if i%7 == 0 {
				ars = append(ars, hostarch.AddrRange{Start: size + 5, End: size + 9})
			}
			dsts := make([]int32, 1+i%4)
			n, err := usermem.CopyInt32StringsInVec(ctx, &usermem.BytesIO{Bytes: buf}, hostarch.AddrRangeSeqFromSlice(ars), dsts, usermem.IOOpts{})
			fmt.Fprintf(w, "i32 %x %s %d %d %s %v\n", buf, rangesString(ars), len(dsts), n, usermemErr(err), dsts)
		}
		for i := 0; i < 40; i++ {
			buf := fill()
			ars := randRanges(r, size)
			seq := usermem.IOSequence{IO: &usermem.BytesIO{Bytes: buf}, Addrs: hostarch.AddrRangeSeqFromSlice(ars)}
			chunk := make([]byte, r.IntN(40))
			var n int
			var err error
			kind := "rd"
			if i%2 == 0 {
				n, err = seq.Reader(ctx).Read(chunk)
			} else {
				kind = "wr"
				for j := range chunk {
					chunk[j] = 0xee
				}
				n, err = seq.Writer(ctx).Write(chunk)
			}
			fmt.Fprintf(w, "seq %s %s %d %d %s %x %x\n", kind, rangesString(ars), len(chunk), n, usermemErr(err), buf, chunk)
		}
	})
}
