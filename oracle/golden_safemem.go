package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/safemem"
)

func init() { registerGolden("safemem", goldenSafemem) }

type blockSpec struct {
	off, n int
	unsafe bool
}

func specString(specs []blockSpec) string {
	var parts []string
	for _, s := range specs {
		u := "s"
		if s.unsafe {
			u = "u"
		}
		parts = append(parts, fmt.Sprintf("%d:%d:%s", s.off, s.n, u))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func randSpecs(r *rand.Rand, size int) []blockSpec {
	var specs []blockSpec
	for i := r.IntN(5); i >= 0; i-- {
		n := r.IntN(40)
		if r.IntN(4) == 0 {
			n = 0
		}
		off := r.IntN(size - n + 1)
		specs = append(specs, blockSpec{off, n, r.IntN(2) == 0})
	}
	return specs
}

func makeSeq(buf []byte, specs []blockSpec) safemem.BlockSeq {
	blocks := make([]safemem.Block, len(specs))
	for i, s := range specs {
		if s.unsafe {
			blocks[i] = safemem.BlockFromUnsafeSlice(buf[s.off : s.off+s.n])
		} else {
			blocks[i] = safemem.BlockFromSafeSlice(buf[s.off : s.off+s.n])
		}
	}
	return safemem.BlockSeqFromSlice(blocks)
}

// seqState prints a sequence with addresses rebased to buf.
func seqState(buf []byte, bs safemem.BlockSeq) string {
	base := uintptr(unsafe.Pointer(&buf[0]))
	var parts []string
	for t := bs; !t.IsEmpty(); t = t.Tail() {
		b := t.Head()
		u := ""
		if b.NeedSafecopy() {
			u = "*"
		}
		parts = append(parts, fmt.Sprintf("%d+%d%s", b.Addr()-base, b.Len(), u))
	}
	return fmt.Sprintf("%d/%d/[%s]", bs.NumBlocks(), bs.NumBytes(), strings.Join(parts, ","))
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return strings.ReplaceAll(err.Error(), " ", "_")
}

func goldenSafemem(dir string) error {
	const size = 256
	r := rand.New(rand.NewPCG(21, 22))
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for i := 0; i < 300; i++ {
			buf := make([]byte, size)
			specs := randSpecs(r, size)
			bs := makeSeq(buf, specs)
			fmt.Fprintf(w, "bs %s %s", specString(specs), seqState(buf, bs))
			for j := r.IntN(6); j >= 0; j-- {
				n := uint64(r.IntN(int(bs.NumBytes()) + 5))
				var op string
				if r.IntN(2) == 0 {
					bs = bs.DropFirst64(n)
					op = "d"
				} else {
					bs = bs.TakeFirst64(n)
					op = "t"
				}
				fmt.Fprintf(w, " %s%d=%s", op, n, seqState(buf, bs))
			}
			fmt.Fprintln(w)
		}
		for i := 0; i < 150; i++ {
			src, dst := make([]byte, size), make([]byte, size)
			for j := range src {
				src[j] = byte(j*7 + 1)
			}
			ds, ss := randSpecs(r, size), randSpecs(r, size)
			kind := []string{"cp", "cu", "rd", "wr"}[i%4]
			var n uint64
			var err error
			dseq, sseq := makeSeq(dst, ds), makeSeq(src, ss)
			rest := ""
			switch kind {
			case "cp":
				n, err = safemem.CopySeq(dseq, sseq)
			case "cu":
				n, err = safemem.CopySeqToUnsafe(dseq, sseq)
			case "rd":
				rd := safemem.BlockSeqReader{Blocks: sseq}
				n, err = rd.ReadToBlocks(dseq)
				rest = seqState(src, rd.Blocks)
			case "wr":
				wr := safemem.BlockSeqWriter{Blocks: dseq}
				n, err = wr.WriteFromBlocks(sseq)
				rest = seqState(dst, wr.Blocks)
			}
			if rest == "" {
				rest = "-"
			}
			fmt.Fprintf(w, "%s %s %s %d %s %s %x\n", kind, specString(ds), specString(ss), n, errString(err), rest, dst)
		}
		for i := 0; i < 50; i++ {
			buf := make([]byte, size)
			for j := range buf {
				buf[j] = 0xff
			}
			specs := randSpecs(r, size)
			n, err := safemem.ZeroSeq(makeSeq(buf, specs))
			fmt.Fprintf(w, "zr %s %d %s %x\n", specString(specs), n, errString(err), buf)
		}
	})
}
