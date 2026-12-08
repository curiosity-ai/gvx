package main

// Golden data for pkg/safecopy. The oracle runs the real Linux build, which
// installs the SIGSEGV and SIGBUS handlers. Only fault-free calls are
// recorded: the C# port cannot recover from a fault (docs/port/divergences.md).
//
//	msg segv|bus <addr> <text>          SegvError and BusError messages
//	msg align <addr> <alignment> <text> AlignmentError messages
//	in|out|cp|zr <srcoff> <dstoff> <n> <done> <err> <dst hex>
//	sw32|sw64|cas32|ld32 <off> <args> <result> <err> <buf hex>
//
// Errors print "nil" or "align:<off>:<alignment>" with the address rebased
// to the buffer.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/safecopy"
)

func init() { registerGolden("safecopy", goldenSafecopy) }

// safecopyKeep makes the golden buffers escape to the heap.
var safecopyKeep [][]uint64

func safecopyErr(err error, base uintptr) string {
	switch e := err.(type) {
	case nil:
		return "nil"
	case safecopy.AlignmentError:
		return fmt.Sprintf("align:%d:%d", e.Addr-base, e.Alignment)
	default:
		return "other:" + strings.ReplaceAll(err.Error(), " ", "_")
	}
}

func goldenSafecopy(dir string) error {
	const size = 256
	r := rand.New(rand.NewPCG(31, 32))
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for _, a := range []uintptr{0, 1, 0xf, 0x1000, 0x7fff_ffff_f000, 0xffff_ffff_ffff_ffff} {
			fmt.Fprintf(w, "msg segv %d %s\n", a, safecopy.SegvError{Addr: a}.Error())
			fmt.Fprintf(w, "msg bus %d %s\n", a, safecopy.BusError{Addr: a}.Error())
			for _, al := range []uintptr{4, 8} {
				fmt.Fprintf(w, "msg align %d %d %s\n", a, al, safecopy.AlignmentError{Addr: a, Alignment: al}.Error())
			}
		}
		// Words keep the buffers 8-byte aligned.
		srcW := make([]uint64, size/8)
		dstW := make([]uint64, size/8)
		// Keep the buffers on the heap. On the stack they could move when the
		// goroutine stack grows, which would shift the rebased error offsets.
		safecopyKeep = append(safecopyKeep, srcW, dstW)
		src := unsafe.Slice((*byte)(unsafe.Pointer(&srcW[0])), size)
		dst := unsafe.Slice((*byte)(unsafe.Pointer(&dstW[0])), size)
		for i := 0; i < 400; i++ {
			for j := range src {
				src[j] = byte(j*13 + 5)
				dst[j] = 0xee
			}
			n := r.IntN(size + 1)
			if r.IntN(4) == 0 {
				n = r.IntN(20)
			}
			so := r.IntN(size - n + 1)
			do := r.IntN(size - n + 1)
			op := []string{"in", "out", "cp", "zr"}[i%4]
			var done uint64
			var err error
			switch op {
			case "in":
				var d int
				d, err = safecopy.CopyIn(dst[do:do+n], unsafe.Pointer(unsafe.SliceData(src[so:])))
				done = uint64(d)
			case "out":
				var d int
				d, err = safecopy.CopyOut(unsafe.Pointer(unsafe.SliceData(dst[do:])), src[so:so+n])
				done = uint64(d)
			case "cp":
				var d uintptr
				d, err = safecopy.Copy(unsafe.Pointer(unsafe.SliceData(dst[do:])), unsafe.Pointer(unsafe.SliceData(src[so:])), uintptr(n))
				done = uint64(d)
			case "zr":
				var d uintptr
				d, err = safecopy.ZeroOut(unsafe.Pointer(unsafe.SliceData(dst[do:])), uintptr(n))
				done = uint64(d)
			}
			fmt.Fprintf(w, "%s %d %d %d %d %s %s\n", op, so, do, n, done, safecopyErr(err, uintptr(unsafe.Pointer(&dst[0]))), hex.EncodeToString(dst))
		}
		buf := dst[:32]
		base := uintptr(unsafe.Pointer(&buf[0]))
		for j := range buf {
			buf[j] = byte(j*29 + 3)
		}
		for i := 0; i < 300; i++ {
			off := r.IntN(17)
			if r.IntN(2) == 0 {
				off &^= 7
			}
			p := unsafe.Pointer(&buf[off])
			op := []string{"sw32", "sw64", "cas32", "ld32"}[r.IntN(4)]
			var args string
			var res uint64
			var err error
			switch op {
			case "sw32":
				v := r.Uint32()
				args = fmt.Sprint(v)
				var old uint32
				old, err = safecopy.SwapUint32(p, v)
				res = uint64(old)
			case "sw64":
				v := r.Uint64()
				args = fmt.Sprint(v)
				res, err = safecopy.SwapUint64(p, v)
			case "cas32":
				cur := *(*uint32)(unsafe.Pointer(&buf[off&^3]))
				old := r.Uint32()
				if r.IntN(2) == 0 {
					old = cur
				}
				v := r.Uint32()
				args = fmt.Sprintf("%d,%d", old, v)
				var prev uint32
				prev, err = safecopy.CompareAndSwapUint32(p, old, v)
				res = uint64(prev)
			case "ld32":
				args = "-"
				var v uint32
				v, err = safecopy.LoadUint32(p)
				res = uint64(v)
			}
			fmt.Fprintf(w, "%s %d %s %d %s %s\n", op, off, args, res, safecopyErr(err, base), hex.EncodeToString(buf))
		}
	})
}
