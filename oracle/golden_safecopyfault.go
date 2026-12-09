package main

// Golden data for pkg/safecopy and pkg/safemem when a copy faults. The real
// Linux build recovers from SIGBUS (a shared mapping of a memfd truncated
// under it) and SIGSEGV (a PROT_NONE page). Each scenario resets the regions:
//
//	trunc: a 4-page memfd mapping; the file holds 5000 bytes, so pages 2
//	       and 3 raise SIGBUS and bytes 5000-8191 read as zero.
//	none:  3 anonymous pages; the middle one is PROT_NONE.
//
// Lines:
//
//	<op> <region> <off> <len> <done> <err> <heap hash> <region hash>
//	<atomic> <region> <off> <result> <err> <region hash>
//	seq <region> <off> <len> <done> <kind> <heap hash>
//
// in copies from the region to a heap buffer, out from the heap to the
// region, cpin and cpout use Copy in each direction, zr zeroes the region.
// Errors print nil, segv:<off>, or bus:<off> with the address rebased to the
// region. Hashes are FNV-1a 64 over the heap buffer and over the readable
// pages of the region.

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/safecopy"
	"z.gfire.dev/gvx/pkg/safemem"
)

func init() { registerGolden("safecopyfault", goldenSafecopyFault) }

const (
	scfPage     = 4096
	scfTruncLen = 4 * scfPage
	scfTruncEOF = 5000
	scfNoneLen  = 3 * scfPage
	scfHeapLen  = 4 * scfPage
)

type scfRegion struct {
	name     string
	mem      []byte
	readable [][2]int // [start, end) ranges that never fault
	reset    func()
}

// scfHeap is the heap buffer; a package variable keeps it off the stack.
var scfHeap []byte

func scfHash(parts ...[]byte) string {
	h := fnv.New64a()
	for _, p := range parts {
		h.Write(p)
	}
	return fmt.Sprintf("%016x", h.Sum64())
}

func (r *scfRegion) hash() string {
	var parts [][]byte
	for _, rg := range r.readable {
		parts = append(parts, r.mem[rg[0]:rg[1]])
	}
	return scfHash(parts...)
}

func scfErr(err error, base uintptr) string {
	switch e := err.(type) {
	case nil:
		return "nil"
	case safecopy.SegvError:
		return fmt.Sprintf("segv:%d", e.Addr-base)
	case safecopy.BusError:
		return fmt.Sprintf("bus:%d", e.Addr-base)
	default:
		return "other:" + err.Error()
	}
}

func goldenSafecopyFault(dir string) error {
	fd, err := unix.MemfdCreate("safecopyfault", 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	tmem, err := unix.Mmap(fd, 0, scfTruncLen, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	defer unix.Munmap(tmem)
	nmem, err := unix.Mmap(-1, 0, scfNoneLen, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return err
	}
	defer unix.Munmap(nmem)
	pattern := make([]byte, scfTruncLen)
	for i := range pattern {
		pattern[i] = byte(i*7 + 3)
	}
	trunc := &scfRegion{name: "trunc", mem: tmem, readable: [][2]int{{0, 2 * scfPage}}, reset: func() {
		if err := unix.Ftruncate(fd, scfTruncLen); err != nil {
			panic(err)
		}
		if _, err := unix.Pwrite(fd, pattern, 0); err != nil {
			panic(err)
		}
		if err := unix.Ftruncate(fd, scfTruncEOF); err != nil {
			panic(err)
		}
	}}
	none := &scfRegion{name: "none", mem: nmem, readable: [][2]int{{0, scfPage}, {2 * scfPage, 3 * scfPage}}, reset: func() {
		if err := unix.Mprotect(nmem[scfPage:2*scfPage], unix.PROT_READ|unix.PROT_WRITE); err != nil {
			panic(err)
		}
		copy(nmem, pattern)
		if err := unix.Mprotect(nmem[scfPage:2*scfPage], unix.PROT_NONE); err != nil {
			panic(err)
		}
	}}
	scfHeap = make([]byte, scfHeapLen)
	resetHeap := func() {
		for i := range scfHeap {
			scfHeap[i] = 0xee
		}
	}
	// Ranges around each region's first faulting page (8192 for trunc,
	// 4096 for none), as offsets from it, plus whole-region copies.
	type span struct{ off, n int }
	spans := func(b, total int) []span {
		s := []span{{0, total}, {b - 1, 1}, {b - 1, 2}, {b, 1}, {b - 16, 16}, {b - 16, 17}, {b - 17, 64},
			{b - 100, 300}, {b - 255, 256}, {b - 256, 257}, {b - 1000, 3000}, {b - 2047, 2100}, {b - 4096, 4096},
			{b - 4096, 4097}, {b - 3000, 5000}, {100, b + 100}, {b - 5, 10}, {b - 33, 40}, {b - 129, 200}}
		var out []span
		for _, x := range s {
			if x.off >= 0 && x.off+x.n <= total && x.n <= scfHeapLen {
				out = append(out, x)
			}
		}
		return out
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for _, r := range []*scfRegion{trunc, none} {
			b := 2 * scfPage
			if r == none {
				b = scfPage
			}
			base := uintptr(unsafe.Pointer(&r.mem[0]))
			for _, op := range []string{"in", "out", "cpin", "cpout", "zr"} {
				for _, s := range spans(b, len(r.mem)) {
					r.reset()
					resetHeap()
					rp := unsafe.Pointer(&r.mem[s.off])
					hp := unsafe.Pointer(&scfHeap[0])
					var done uint64
					var err error
					switch op {
					case "in":
						var n int
						n, err = safecopy.CopyIn(scfHeap[:s.n], rp)
						done = uint64(n)
					case "out":
						var n int
						n, err = safecopy.CopyOut(rp, scfHeap[:s.n])
						done = uint64(n)
					case "cpin":
						var n uintptr
						n, err = safecopy.Copy(hp, rp, uintptr(s.n))
						done = uint64(n)
					case "cpout":
						var n uintptr
						n, err = safecopy.Copy(rp, hp, uintptr(s.n))
						done = uint64(n)
					case "zr":
						var n uintptr
						n, err = safecopy.ZeroOut(rp, uintptr(s.n))
						done = uint64(n)
					}
					fmt.Fprintf(w, "%s %s %d %d %d %s %s %s\n", op, r.name, s.off, s.n, done, scfErr(err, base), scfHash(scfHeap), r.hash())
				}
			}
			// Atomics on the last readable word, the first faulting word,
			// and the start of the region.
			for _, off := range []int{0, b - 8, b} {
				for _, op := range []string{"sw32", "sw64", "cas32", "ld32"} {
					r.reset()
					p := unsafe.Pointer(&r.mem[off])
					var res uint64
					var err error
					switch op {
					case "sw32":
						var v uint32
						v, err = safecopy.SwapUint32(p, 0x11223344)
						res = uint64(v)
					case "sw64":
						res, err = safecopy.SwapUint64(p, 0x1122334455667788)
					case "cas32":
						var v uint32
						v, err = safecopy.CompareAndSwapUint32(p, uint32(byte(off*7+3))|uint32(byte(off*7+10))<<8|uint32(byte(off*7+17))<<16|uint32(byte(off*7+24))<<24, 0xa5a5a5a5)
						res = uint64(v)
					case "ld32":
						var v uint32
						v, err = safecopy.LoadUint32(p)
						res = uint64(v)
					}
					if err != nil {
						res = 0
					}
					fmt.Fprintf(w, "%s %s %d %d %s %s\n", op, r.name, off, res, scfErr(err, base), r.hash())
				}
			}
			// safemem: a sequence of two region blocks, split at the first
			// faulting page, copied into the heap.
			for _, s := range spans(b, len(r.mem)) {
				if s.off >= b || s.off+s.n <= b {
					continue
				}
				r.reset()
				resetHeap()
				first := safemem.BlockFromUnsafePointer(unsafe.Pointer(&r.mem[s.off]), b-s.off)
				second := safemem.BlockFromUnsafePointer(unsafe.Pointer(&r.mem[b]), s.off+s.n-b)
				srcs := safemem.BlockSeqFromSlice([]safemem.Block{first, second})
				n, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(scfHeap[:s.n])), srcs)
				// The port's safemem returns the fault as an Errno, which keeps
				// the signal but not the address.
				kind := "nil"
				switch err.(type) {
				case nil:
				case safecopy.SegvError:
					kind = "segv"
				case safecopy.BusError:
					kind = "bus"
				default:
					kind = "other:" + err.Error()
				}
				fmt.Fprintf(w, "seq %s %d %d %d %s %s\n", r.name, s.off, s.n, n, kind, scfHash(scfHeap))
			}
		}
	})
}
