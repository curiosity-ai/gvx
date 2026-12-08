//go:build ignore

package main

// The emitter of the pgallochost shadow. The copy holds the portable pgalloc
// files with the Linux memfd backing, plus the pure logic of the Windows and
// macOS backings: residency_windows.go whole, the guest-page allocation
// alignment and host page spans of memory_file_windows.go, and the
// resident-buffer normalization and resident-page zeroing of
// memory_file_darwin.go (renamed so they sit beside the Linux versions).

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// windowsBacking keeps the residency fields of the Windows type; the section
// fields reach Win32 and stay out of the copy.
type windowsBacking struct {
	residencyMu  sync.Mutex
	residencyFns atomic.Pointer[[]*residencyObserver]
}

// The Darwin mincore bits, which the Linux build of internal/xsys/unix lacks.
// The constants step pins them against GOOS=darwin.
const (
	shadowMincoreIncore        = 0x1
	shadowMincoreModified      = 0x4
	shadowMincoreModifiedOther = 0x10
	shadowMincorePagedOut      = 0x20
)

// shadowHostPage stands for unix.Getpagesize() on Apple silicon.
var shadowHostPage = 16384

// shadowMincoreFn answers the mincore calls of zeroResidentHostPages.
var shadowMincoreFn func(s, vec []byte) error

func shadowMincore(s, vec []byte) error { return shadowMincoreFn(s, vec) }

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	pure(w)
	if err := scenarios(w); err != nil {
		panic(err)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func seedOf(name string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(name))
	return h.Sum64()
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("errno %d", uintptr(errno))
	}
	return "err " + err.Error()
}

// alignedBuf returns a buffer of n bytes and the offset of its first 64 KiB
// boundary.
func alignedBuf(n int) ([]byte, int) {
	buf := make([]byte, n+65536)
	addr := uintptr(unsafe.Pointer(&buf[0]))
	return buf, int(((addr + 65535) &^ 65535) - addr)
}

func pure(w *bufio.Writer) {
	pg := uint64(hostarch.PageSize)
	r := rand.New(rand.NewPCG(seedOf("pgallochost-pure"), 1))

	// Guest-page allocation ranges of the Windows backing.
	for i := 0; i < 300; i++ {
		start := uint64(r.IntN(64)) * pg
		gap := memmap.FileRange{Start: start, End: start + uint64(r.IntN(40))*pg}
		length := uint64(1+r.IntN(32)) * pg
		dir := Direction(r.IntN(2))
		fr, ok := winAlignSmallAllocRange(gap, length, dir)
		fmt.Fprintf(w, "walign %d %d %d %d => %t %d %d\n", gap.Start, gap.End, length, dir, ok, fr.Start, fr.End)
	}

	// Host page spans, relative to a 64 KiB-aligned base.
	buf, base := alignedBuf(1 << 20)
	for i := 0; i < 300; i++ {
		off := r.IntN(65536)
		n := r.IntN(65536)
		if r.IntN(4) == 0 {
			off &^= 4095
		}
		if r.IntN(4) == 0 {
			n &^= 4095
		}
		region := buf[base+off : base+off+n]
		b := uintptr(unsafe.Pointer(&buf[base]))
		as, al := alignedHostPageSpan(region)
		os_, ol := outwardHostPageSpan(region)
		if al != 0 {
			as -= b
		}
		if ol != 0 || os_ != 0 {
			os_ -= b
		}
		fmt.Fprintf(w, "span %d %d => %d %d %d %d\n", off, n, as, al, os_, ol)
	}

	// Darwin resident status bytes to commitment bits.
	for i := 0; i < 8; i++ {
		b := make([]byte, 64)
		for j := range b {
			b[j] = byte(r.IntN(256))
			if r.IntN(3) == 0 {
				b[j] = []byte{0, 1, 2, 0x4, 0x10, 0x20, 0x80, 0x81, 0x83}[r.IntN(9)]
			}
		}
		in := fmt.Sprintf("%x", b)
		(&MemoryFile{}).darwinNormalizeResidentBuf(b)
		fmt.Fprintf(w, "normalize %s => %x\n", in, b)
	}

	// Zeroing of resident host pages without MADV_ZERO.
	statuses := []byte{0, 1, 2, 3, 0x4, 0x20, 0x21, 0x80, 0x81, 0x83}
	for i := 0; i < 40; i++ {
		hp := shadowHostPage
		pages := 1 + r.IntN(6)
		n := pages*hp - []int{0, 4096, 100, 12288}[r.IntN(4)]
		if i == 39 {
			// Cross the 1024-host-page step.
			pages = 1030
			n = pages * hp
		}
		mem, base := alignedBuf(n)
		bs := mem[base : base+n]
		for j := range bs {
			bs[j] = 0xff
		}
		st := make([]byte, (n+4095)/4096)
		for j := range st {
			st[j] = statuses[r.IntN(len(statuses))]
			if i == 39 {
				st[j] = statuses[(j/4)%len(statuses)]
			}
		}
		fail := r.IntN(8) == 0 && i != 39
		b0 := uintptr(unsafe.Pointer(&bs[0]))
		shadowMincoreFn = func(s, vec []byte) error {
			if fail {
				return errors.New("fail")
			}
			off := int((uintptr(unsafe.Pointer(&s[0])) - b0) / 4096)
			copy(vec, st[off:off+len(vec)])
			return nil
		}
		zeroResidentHostPages(bs)
		// One character per 4 KiB page: z all zero, f all 0xff, m mixed.
		var zm strings.Builder
		for p := 0; p < n; p += 4096 {
			end := min(p+4096, n)
			z, ff := true, true
			for _, c := range bs[p:end] {
				z = z && c == 0
				ff = ff && c == 0xff
			}
			switch {
			case z:
				zm.WriteByte('z')
			case ff:
				zm.WriteByte('f')
			default:
				zm.WriteByte('m')
			}
		}
		stText := fmt.Sprintf("%x", st)
		zmText := zm.String()
		if i == 39 {
			h := fnv.New64a()
			h.Write([]byte(zmText))
			zmText = fmt.Sprintf("fnv:%x:%d", h.Sum64(), strings.Count(zmText, "z"))
			stText = "formula"
		}
		fmt.Fprintf(w, "zero %d %d %t %s => %s\n", hp, n, fail, stText, zmText)
	}

	// Expansion of host-page residency to guest pages.
	mem, mbase := alignedBuf(2 << 20)
	b0 := uintptr(unsafe.Pointer(&mem[mbase]))
	for i := 0; i < 200; i++ {
		hp := []uintptr{16384, 65536}[r.IntN(2)]
		off := r.IntN(256) * 4096
		if r.IntN(10) == 0 {
			off += 512
		}
		n := r.IntN(300 * 1024)
		s := mem[mbase+off : mbase+off+n]
		out := make([]byte, (n+4095)/4096)
		var calls string
		var err error
		if len(s) == 0 {
			err = mincoreExpandHostPages(nil, out, hp, nil)
		} else {
			err = mincoreExpandHostPages(s, out, hp, func(base, span uintptr, vec []byte) error {
				calls = fmt.Sprintf("%d %d %d", base-b0, span, len(vec))
				for j := range vec {
					vec[j] = byte((int(base-b0)/int(hp)+j)*7 + 3)
				}
				return nil
			})
		}
		fmt.Fprintf(w, "expand %d %d %d => %s [%s] %x\n", hp, off, n, errText(err), calls, out)
	}
}

func pgString(f *MemoryFile) string {
	s := f.String()
	i := strings.Index(s, "subreleased:\n")
	if i < 0 {
		return s
	}
	i += len("subreleased:\n")
	j := strings.Index(s, "memAcct:\n")
	lines := strings.Split(strings.TrimSuffix(s[i:j], "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return s
	}
	off := func(l string) uint64 {
		v, _ := strconv.ParseUint(strings.TrimPrefix(strings.Split(l, ":")[0], "- 0x"), 16, 64)
		return v
	}
	slices.SortFunc(lines, func(a, b string) int { return cmp.Compare(off(a), off(b)) })
	return s[:i] + strings.Join(lines, "\n") + "\n" + s[j:]
}

func pgAcct(m *usage.MemoryLocked) string {
	var parts []string
	for cg := uint32(0); cg < 3; cg++ {
		s, t := m.CopyPerCg(cg)
		parts = append(parts, fmt.Sprintf("%v %d", s, t))
	}
	return strings.Join(parts, " | ")
}

// scenarios drives the Windows residency methods on a memfd MemoryFile:
// "uncommitted", "mark", "observe", "stop", and "scan" lines between
// allocations and releases. Observers set bit 0 of every page whose index
// is a multiple of their modulus and log their calls.
func scenarios(w *bufio.Writer) error {
	pg := uint64(hostarch.PageSize)
	for script := 0; script < 10; script++ {
		r := rand.New(rand.NewPCG(seedOf("pgallochost-winresidency"), uint64(script)))
		fd, err := memutil.CreateMemFD("pgallochost", 0)
		if err != nil {
			return err
		}
		acct := usage.NewMemoryLocked()
		f, err := NewMemoryFile(os.NewFile(uintptr(fd), "pgallochost"), MemoryFileOpts{
			DelayedEviction:      DelayedEvictionManual,
			DisableIMAWorkAround: true,
			Accounting:           acct,
		})
		if err != nil {
			return err
		}
		var held []memmap.FileRange
		pick := func() (int, memmap.FileRange) {
			i := r.IntN(len(held))
			h := held[i]
			n := h.Length() / pg
			a := uint64(r.IntN(int(n)))
			b := a + 1 + uint64(r.IntN(int(n-a)))
			if r.IntN(3) == 0 {
				a, b = 0, n
			}
			return i, memmap.FileRange{Start: h.Start + a*pg, End: h.Start + b*pg}
		}
		var lastSeq uint64
		type obs struct {
			id   int
			stop func()
		}
		var observers []obs
		nextObs := 0
		var obsLog []string
		fmt.Fprintf(w, "new %d\n", script)
		for step := 0; step < 70; step++ {
			var line, res string
			dump := false
			obsLog = obsLog[:0]
			switch op := r.IntN(14); {
			case op < 3 || len(held) == 0:
				opts := AllocOpts{
					Kind:    usage.MemoryKind(1 + r.IntN(5)),
					MemCgID: uint32(r.IntN(3)),
					Mode:    []AllocationMode{AllocateUncommitted, AllocateCallerIndirectCommit, AllocateAndCommit, AllocateAndWritePopulate}[r.IntN(4)],
					Dir:     Direction(r.IntN(2)),
				}
				length := uint64(1+r.IntN(16)) * pg
				line = fmt.Sprintf("alloc %d %d %d %d %d", length, opts.Kind, opts.MemCgID, opts.Mode, opts.Dir)
				fr, err := f.Allocate(length, opts)
				if err != nil {
					res = "err " + err.Error()
				} else {
					held = append(held, fr)
					res = fr.String()
				}
			case op < 5:
				i, fr := pick()
				h := held[i]
				held = slices.Delete(held, i, i+1)
				if h.Start < fr.Start {
					held = append(held, memmap.FileRange{Start: h.Start, End: fr.Start})
				}
				if fr.End < h.End {
					held = append(held, memmap.FileRange{Start: fr.End, End: h.End})
				}
				line = fmt.Sprintf("decref %d %d", fr.Start, fr.End)
				f.DecRef(fr)
				if err := f.WaitReleaserIdle(context.Background()); err != nil {
					return err
				}
				res = "ok"
			case op < 6:
				_, fr := pick()
				line = fmt.Sprintf("decommit %d %d", fr.Start, fr.End)
				f.Decommit(fr)
				res = "ok"
			case op < 8:
				_, fr := pick()
				if r.IntN(4) == 0 {
					fr.End += uint64(r.IntN(8)) * pg
				}
				line = fmt.Sprintf("uncommitted %d %d", fr.Start, fr.End)
				rs, seq := f.UncommittedRanges(fr)
				lastSeq = seq
				res = fmt.Sprintf("%d %v", seq, rs)
			case op < 10:
				_, fr := pick()
				n := int(fr.Length() / pg)
				if r.IntN(4) == 0 {
					n = r.IntN(n + 3)
				}
				resident := make([]byte, n)
				for j := range resident {
					resident[j] = byte(r.IntN(4))
				}
				seq := []uint64{lastSeq, 0, ^uint64(0)}[r.IntN(3)]
				line = fmt.Sprintf("mark %d %d %x %d", fr.Start, fr.End, resident, seq)
				f.MarkCommittedPages(fr, resident, seq)
				res = "ok"
			case op < 11:
				id := nextObs
				nextObs++
				mod := uint64(2 + r.IntN(3))
				line = fmt.Sprintf("observe %d %d", id, mod)
				stop := f.ObserveResidency(func(fr memmap.FileRange, resident []byte) {
					zeros := 0
					for j := range resident {
						if resident[j]&1 == 0 {
							zeros++
						}
						if (fr.Start/pg+uint64(j))%mod == 0 {
							resident[j] |= 1
						}
					}
					obsLog = append(obsLog, fmt.Sprintf("obs %d %d %d %d %d", id, fr.Start, fr.End, len(resident), zeros))
				})
				observers = append(observers, obs{id, stop})
				res = "ok"
			case op < 12:
				if len(observers) == 0 {
					line = "stop none"
					res = "ok"
					break
				}
				i := r.IntN(len(observers))
				o := observers[i]
				o.stop()
				if r.IntN(2) == 0 {
					o.stop()
				} else {
					observers = slices.Delete(observers, i, i+1)
				}
				line = fmt.Sprintf("stop %d", o.id)
				res = "ok"
			case op < 13:
				line = "scan"
				if err := f.UpdateUsage(map[uint32]struct{}{0: {}, 1: {}, 2: {}}); err != nil {
					res = "err " + err.Error()
					break
				}
				total, _ := f.TotalUsage()
				unacct, _ := f.UnaccountedUsage()
				res = fmt.Sprintf("%d %d", total, unacct)
			default:
				line = "dump"
				res = "ok"
				dump = true
			}
			st := f.AllocationStats()
			fmt.Fprintf(w, "%s => %s ; %s ; %d %d %d\n", line, res, pgAcct(acct), st.AllocatedBytes, st.PendingReleaseBytes, f.TotalSize())
			for _, l := range obsLog {
				fmt.Fprintf(w, "  %s\n", l)
			}
			if dump {
				fmt.Fprintf(w, "%send\n", pgString(f))
			}
		}
		f.Destroy()
	}
	return nil
}
